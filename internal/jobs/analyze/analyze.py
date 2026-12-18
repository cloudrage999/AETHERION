# AETHERION sandboxed data analysis runner (CAP-INT-089, CAP-DAT-013, CAP-DAT-014).
#
# Runs inside the analytics image with no network. It loads the inputs listed in
# /work/src/manifest.json into an in-memory DuckDB database, profiles them, then turns off all
# file and network access and runs one read-only SQL statement. It writes /work/out/result.json.
import json
import os
import sys
import time
import xml.etree.ElementTree as ET

import duckdb
import pyarrow as pa
import pyarrow.ipc as ipc

SRC = "/work/src"
OUT = "/work/out/result.json"
started = time.time()


def fail(msg):
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w") as f:
        json.dump({"error": msg}, f)
    print(msg, file=sys.stderr)
    sys.exit(3)


def quote(name):
    return '"' + name.replace('"', '""') + '"'


def literal(s):
    return "'" + s.replace("'", "''") + "'"


def xml_table(path, record):
    root = ET.parse(path).getroot()
    rows = []
    elems = root.findall(record) if record else list(root)
    for el in elems:
        row = dict(el.attrib)
        for child in el:
            if len(child) == 0:
                row[child.tag] = (child.text or "").strip()
        if not row and el.text and el.text.strip():
            row[el.tag] = el.text.strip()
        rows.append(row)
    cols = []
    for r in rows:
        for k in r:
            if k not in cols:
                cols.append(k)
    return pa.table({c: [r.get(c) for r in rows] for c in cols}) if cols else pa.table({})


def xlsx_table(path, sheet):
    import openpyxl
    wb = openpyxl.load_workbook(path, read_only=True, data_only=True)
    ws = wb[sheet] if sheet else wb.worksheets[0]
    it = ws.iter_rows(values_only=True)
    header = next(it, None)
    if header is None:
        return pa.table({})
    names = [str(h) if h is not None else "column%d" % i for i, h in enumerate(header)]
    data = [list(r) for r in it if any(v is not None for v in r)]
    cols = {}
    for i, n in enumerate(names):
        vals = [r[i] if i < len(r) else None for r in data]
        kinds = {type(v) for v in vals if v is not None}
        if len(kinds) > 1:
            vals = [None if v is None else str(v) for v in vals]
        cols[n] = vals
    return pa.table(cols)


def arrow_table(path):
    with open(path, "rb") as f:
        head = f.read(6)
    if head == b"ARROW1":
        return ipc.open_file(path).read_all()
    return ipc.open_stream(path).read_all()


def main():
    with open(os.path.join(SRC, "manifest.json")) as f:
        m = json.load(f)
    con = duckdb.connect(":memory:", config={"threads": int(m.get("threads", 2)), "memory_limit": "%dMB" % int(m.get("memory_mb", 512)),
                                             "autoinstall_known_extensions": False, "autoload_known_extensions": False})
    profiles = []
    for inp in m["inputs"]:
        name, fmt = inp["name"], inp["format"]
        path = os.path.join(SRC, inp["file"])
        t = quote(name)
        try:
            if fmt in ("csv", "tsv"):
                delim = "\t" if fmt == "tsv" else inp.get("delimiter") or ","
                con.execute("CREATE TABLE %s AS SELECT * FROM read_csv(%s, delim=%s, header=true, auto_detect=true)" % (t, literal(path), literal(delim)))
            elif fmt == "json":
                con.execute("CREATE TABLE %s AS SELECT * FROM read_json(%s, format='array')" % (t, literal(path)))
            elif fmt == "jsonl":
                con.execute("CREATE TABLE %s AS SELECT * FROM read_json(%s, format='newline_delimited')" % (t, literal(path)))
            elif fmt == "parquet":
                con.execute("CREATE TABLE %s AS SELECT * FROM read_parquet(%s)" % (t, literal(path)))
            else:
                tbl = {"arrow": lambda: arrow_table(path), "xlsx": lambda: xlsx_table(path, inp.get("sheet")),
                       "xml": lambda: xml_table(path, inp.get("record"))}[fmt]()
                con.register("_aeth_in", tbl)
                con.execute("CREATE TABLE %s AS SELECT * FROM _aeth_in" % t)
                con.unregister("_aeth_in")
        except Exception as e:
            fail("input %s (%s): %s" % (name, fmt, str(e).splitlines()[0]))
        cols = con.execute("SELECT column_name, data_type FROM information_schema.columns WHERE table_name = ? ORDER BY ordinal_position", [name]).fetchall()
        rows = con.execute("SELECT count(*) FROM %s" % t).fetchone()[0]
        prof = []
        for c, ty in cols:
            nulls, distinct = con.execute("SELECT count(*) - count(%s), approx_count_distinct(%s) FROM %s" % (quote(c), quote(c), t)).fetchone()
            prof.append({"name": c, "type": ty, "nulls": nulls, "approx_distinct": distinct})
        profiles.append({"name": name, "format": fmt, "bytes": os.path.getsize(path), "rows": rows, "columns": prof})
        os.remove(path)

    # From here on user SQL runs: no files, no network, no extensions, settings locked.
    con.execute("SET enable_external_access = false")
    con.execute("SET lock_configuration = true")
    stmts = duckdb.extract_statements(m["sql"])
    if len(stmts) != 1:
        fail("the query must be exactly one statement, found %d" % len(stmts))
    if stmts[0].type != duckdb.StatementType.SELECT:
        fail("only read-only queries (SELECT, WITH ..., VALUES) are allowed, not %s" % stmts[0].type.name)
    try:
        rel = con.sql(m["sql"])
        cols = [{"name": n, "type": str(t)} for n, t in zip(rel.columns, rel.types)]
        limit = int(m.get("max_rows", 1000))
        rows = rel.limit(limit + 1).fetchall()
    except Exception as e:
        fail("query: " + str(e).splitlines()[0])
    truncated = len(rows) > limit
    rows = rows[:limit]

    def cell(v):
        if v is None or isinstance(v, (bool, int, float, str)):
            return v
        return str(v)

    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w") as f:
        json.dump({"columns": cols, "rows": [[cell(v) for v in r] for r in rows], "row_count": len(rows), "truncated": truncated,
                   "inputs": profiles, "engine": "duckdb " + duckdb.__version__, "elapsed_ms": int((time.time() - started) * 1000)}, f, default=str)


main()
