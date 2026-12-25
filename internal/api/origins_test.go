package api_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

// TestChangeOriginsAccepted checks that every change origin the code sets is allowed by the
// database's origin check, so a migration that rebuilds the check cannot drop one again.
func TestChangeOriginsAccepted(t *testing.T) {
	e := setup(t)
	var def string
	if err := e.srv.DB.System(e.ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(e.ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname='change_requests_origin_check'`).Scan(&def)
	}); err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`Origin:\s*"([a-z_]+)"`)
	found := map[string]bool{"user": true, "environment_apply": true, "environment_teardown": true}
	_ = filepath.WalkDir("../", func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		b, _ := os.ReadFile(p)
		for _, m := range re.FindAllStringSubmatch(string(b), -1) {
			if !strings.HasSuffix(m[1], "_") {
				found[m[1]] = true
			}
		}
		return nil
	})
	if len(found) < 8 {
		t.Fatalf("found too few origins in the code: %v", found)
	}
	for o := range found {
		if !strings.Contains(def, "'"+o+"'") {
			t.Errorf("origin %q is used by the code but refused by %s", o, def)
		}
	}
}
