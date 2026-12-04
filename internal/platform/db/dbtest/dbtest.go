// Package dbtest gives each test package its own disposable PostgreSQL
// database so packages can run in parallel without sharing state.
package dbtest

import (
	"context"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

var safe = regexp.MustCompile(`[^a-z0-9_]`)

// Fresh drops and recreates the database "<base>_<name>" next to the one in
// AETHER_TEST_DATABASE_URL and returns its URL. It skips the test when the
// variable is unset.
func Fresh(t testing.TB, name string) string {
	t.Helper()
	base := os.Getenv("AETHER_TEST_DATABASE_URL")
	if base == "" {
		t.Skip("AETHER_TEST_DATABASE_URL not set")
	}
	u, err := url.Parse(base)
	if err != nil {
		t.Fatalf("dbtest: parse url: %v", err)
	}
	dbName := strings.TrimPrefix(u.Path, "/") + "_" + safe.ReplaceAllString(strings.ToLower(name), "_")
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, base)
	if err != nil {
		t.Fatalf("dbtest: connect: %v", err)
	}
	defer conn.Close(ctx)
	ident := pgx.Identifier{dbName}.Sanitize()
	if _, err := conn.Exec(ctx, "DROP DATABASE IF EXISTS "+ident+" WITH (FORCE)"); err != nil {
		t.Fatalf("dbtest: drop: %v", err)
	}
	if _, err := conn.Exec(ctx, "CREATE DATABASE "+ident); err != nil {
		t.Fatalf("dbtest: create: %v", err)
	}
	u.Path = "/" + dbName
	return u.String()
}
