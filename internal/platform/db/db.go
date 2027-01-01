// Package db owns the PostgreSQL pool, migrations and tenant-scoped transactions.
package db

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// DB wraps a pgx pool.
type DB struct {
	Pool *pgxpool.Pool
	// dropRole is true when the login role bypasses RLS (superuser/BYPASSRLS); tenant
	// transactions then SET LOCAL ROLE aether_app so policies apply.
	dropRole bool
	// AllowNewer lets Migrate go on with a database that a newer version has migrated.
	AllowNewer bool
}

// Querier is satisfied by pgx.Tx and *pgxpool.Pool.
type Querier interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// ErrNewerDatabase is returned when the database was migrated by a newer version than this one.
var ErrNewerDatabase = errors.New("the database belongs to a newer version of AETHERION; start that version, restore the backup from before the upgrade, or set AETHER_ALLOW_NEWER_DATABASE=true to go on at your own risk")

// ErrNotFound is returned when a row does not exist (or is not visible to the tenant).
var ErrNotFound = errors.New("not found")

// Open connects with bounded pool settings and verifies connectivity.
func Open(ctx context.Context, url string, maxConns int32) (*DB, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, fmt.Errorf("parse database url: %w", err)
	}
	if maxConns > 0 {
		cfg.MaxConns = maxConns
	}
	cfg.MaxConnIdleTime = 5 * time.Minute
	cfg.ConnConfig.RuntimeParams["application_name"] = "aetherd"
	cfg.AfterConnect = func(ctx context.Context, c *pgx.Conn) error { return lifeSigns(ctx, c, cfg.ConnConfig.RuntimeParams) }
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := pool.Ping(pctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping database: %w", err)
	}
	return &DB{Pool: pool}, nil
}

// serverSettings make PostgreSQL notice within half a minute that a client is gone without a word:
// its machine lost power or its network was cut. Otherwise it waits two hours by default, and
// until then the lost session keeps its locks, the leader's among them, so no other replica can
// run the schedulers. The last one ends a transaction that a stuck client left open.
var serverSettings = [][2]string{
	{"tcp_keepalives_idle", "5"}, {"tcp_keepalives_interval", "5"}, {"tcp_keepalives_count", "3"},
	{"tcp_user_timeout", "20000"}, {"idle_in_transaction_session_timeout", "300000"},
}

// lifeSigns applies serverSettings, except those the database URL sets itself. They are sent as
// statements because a connection pooler in between may refuse them as startup parameters. A server
// that does not accept them still works, only with a slower failover.
func lifeSigns(ctx context.Context, c *pgx.Conn, own map[string]string) error {
	for _, kv := range serverSettings {
		if _, ok := own[kv[0]]; ok {
			continue
		}
		if _, err := c.Exec(ctx, `SELECT set_config($1,$2,false)`, kv[0], kv[1]); err != nil {
			var pg *pgconn.PgError
			if !errors.As(err, &pg) {
				return err
			}
			slog.Warn("the database server does not take a connection setting; failover may be slow", "setting", kv[0], "err", err)
		}
	}
	return nil
}

// Close closes the pool.
func (d *DB) Close() { d.Pool.Close() }

// Migrate applies embedded migrations in order, each in its own transaction,
// guarded by an advisory lock so concurrent aetherd replicas are safe.
func (d *DB) Migrate(ctx context.Context) ([]string, error) {
	conn, err := d.Pool.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock(7419001)`); err != nil {
		return nil, err
	}
	defer conn.Exec(context.Background(), `SELECT pg_advisory_unlock(7419001)`) //nolint:errcheck
	if _, err := conn.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		return nil, err
	}
	entries, err := fs.ReadDir(migrationFS, "migrations")
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".sql") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	// An older version does not know what a newer schema means, so it must not write to it.
	known := make([]string, len(names))
	for i, n := range names {
		known[i] = strings.TrimSuffix(n, ".sql")
	}
	var newer []string
	if err := conn.QueryRow(ctx, `SELECT coalesce(array_agg(version ORDER BY version),'{}') FROM schema_migrations WHERE version <> ALL($1)`, known).Scan(&newer); err != nil {
		return nil, err
	}
	if len(newer) > 0 && !d.AllowNewer {
		return nil, fmt.Errorf("%w: it has %s", ErrNewerDatabase, strings.Join(newer, ", "))
	}
	var applied []string
	for _, name := range names {
		version := strings.TrimSuffix(name, ".sql")
		var exists bool
		if err := conn.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version=$1)`, version).Scan(&exists); err != nil {
			return applied, err
		}
		if exists {
			continue
		}
		sqlBytes, err := migrationFS.ReadFile("migrations/" + name)
		if err != nil {
			return applied, err
		}
		tx, err := conn.Begin(ctx)
		if err != nil {
			return applied, err
		}
		if _, err := tx.Exec(ctx, string(sqlBytes)); err != nil {
			_ = tx.Rollback(ctx)
			return applied, fmt.Errorf("migration %s: %w", name, err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations(version) VALUES ($1)`, version); err != nil {
			_ = tx.Rollback(ctx)
			return applied, err
		}
		if err := tx.Commit(ctx); err != nil {
			return applied, err
		}
		applied = append(applied, version)
	}
	var bypass, hasRole bool
	if err := conn.QueryRow(ctx, `SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname=current_user`).Scan(&bypass); err != nil {
		return applied, err
	}
	_ = conn.QueryRow(ctx, `SELECT pg_has_role(current_user, 'aether_app', 'MEMBER')`).Scan(&hasRole)
	if bypass && !hasRole {
		return applied, errors.New("database role bypasses row-level security and role aether_app is unavailable; refusing to start")
	}
	d.dropRole = bypass
	return applied, nil
}

// InTenant runs fn in a transaction scoped to tenantID: RLS only exposes that tenant's rows.
func (d *DB) InTenant(ctx context.Context, tenantID string, fn func(tx pgx.Tx) error) error {
	if tenantID == "" {
		return errors.New("db: empty tenant id")
	}
	return d.tx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, tenantID); err != nil {
			return err
		}
		if d.dropRole {
			if _, err := tx.Exec(ctx, `SET LOCAL ROLE aether_app`); err != nil {
				return err
			}
		}
		return fn(tx)
	})
}

// System runs fn in a transaction with RLS bypassed. Only for platform-level paths
// (authentication, job claiming, outbox dispatch); never for request handlers on tenant data.
func (d *DB) System(ctx context.Context, fn func(tx pgx.Tx) error) error {
	return d.tx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT set_config('app.system', 'on', true)`); err != nil {
			return err
		}
		return fn(tx)
	})
}

func (d *DB) tx(ctx context.Context, fn func(tx pgx.Tx) error) error {
	tx, err := d.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background()) //nolint:errcheck
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// IsUniqueViolation reports whether err is a unique constraint violation.
func IsUniqueViolation(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && pg.Code == "23505"
}

// IsForeignKeyViolation reports whether err is a foreign key violation.
func IsForeignKeyViolation(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && pg.Code == "23503"
}

// NotFound maps pgx.ErrNoRows to ErrNotFound.
func NotFound(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	return err
}
