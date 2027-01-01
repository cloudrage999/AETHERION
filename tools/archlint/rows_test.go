package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestUncheckedRows(t *testing.T) {
	dir := t.TempDir()
	src := `package p
func bad(q func() R) { rows := q(); for rows.Next() {}; rows = q(); for rows.Next() {}; _ = rows.Err() }
func good(q func() R) error { rows := q(); for rows.Next() {}; return rows.Err() }
`
	if err := os.WriteFile(filepath.Join(dir, "p.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := uncheckedRows(dir)
	if err != nil || len(got) != 1 {
		t.Fatalf("want the first loop of bad only, got %v, %v", got, err)
	}
}
