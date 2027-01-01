package db_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/db/dbtest"
)

// TestMigrateRefusesNewerDatabase: an older version must not write to a schema it does not know.
func TestMigrateRefusesNewerDatabase(t *testing.T) {
	ctx := context.Background()
	d, err := db.Open(ctx, dbtest.Fresh(t, "migrate"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if first, err := d.Migrate(ctx); err != nil || len(first) == 0 {
		t.Fatal(first, err)
	}
	if again, err := d.Migrate(ctx); err != nil || len(again) != 0 {
		t.Fatalf("a second start must change nothing: %v %v", again, err)
	}
	if _, err := d.Pool.Exec(ctx, `INSERT INTO schema_migrations(version) VALUES ('9999_from_the_future')`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Migrate(ctx); !errors.Is(err, db.ErrNewerDatabase) || !strings.Contains(err.Error(), "9999_from_the_future") {
		t.Fatalf("newer database: %v", err)
	}
	d.AllowNewer = true
	if _, err := d.Migrate(ctx); err != nil {
		t.Fatalf("with the override: %v", err)
	}
}
