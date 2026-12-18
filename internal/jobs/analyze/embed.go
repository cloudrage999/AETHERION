// Package analyze holds the data analysis runner that the worker places in the sandbox.
package analyze

import _ "embed"

// Script is the Python runner (analyze.py): it loads the inputs into DuckDB, profiles them,
// turns off file and network access and runs one read-only query.
//
//go:embed analyze.py
var Script []byte
