package postgres

import (
	"context"
	"fmt"
	"github.com/aetherion/aetherion/pkg/provider/netguard"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/bench"
)

// BenchWorkloads lists the database benchmarks (CAP-NEX-031). Both are reads.
func (p *Provider) BenchWorkloads() []provider.BenchWorkload {
	return []provider.BenchWorkload{
		{Name: "select1", Kind: "database", Description: "SELECT 1 round trips over a pool with one connection per concurrent worker: network plus protocol overhead."},
		{Name: "query", Kind: "database", Description: "A query you supply, run in a READ ONLY transaction with a 30 s statement timeout; writes fail.",
			Params: []provider.ParamSpec{{Name: "sql", Type: "string", Required: true}, {Name: "database", Type: "string"}}},
	}
}

// Bench runs a database workload.
func (p *Provider) Bench(ctx context.Context, c provider.Connection, req bench.Request) (*bench.Result, error) {
	pc, err := parseConfig(c.Config)
	if err != nil {
		return nil, provider.Permanent("invalid configuration", err)
	}
	db := provider.StringParam(req.Params, "database")
	if db == "" {
		db = pc.database
	}
	if !validDBName(db) {
		return nil, provider.Business("invalid database name")
	}
	sql := provider.StringParam(req.Params, "sql")
	switch req.Workload {
	case "select1":
		sql = "SELECT 1"
	case "query":
		if strings.TrimSpace(sql) == "" || len(sql) > 10000 {
			return nil, provider.Business("sql is required (at most 10000 characters)")
		}
	default:
		return nil, provider.Business("unknown workload %q", req.Workload)
	}
	if err := req.Validate(); err != nil {
		return nil, provider.Business("%v", err)
	}
	cfg, err := pgxpool.ParseConfig(pc.dsn(c.Secret, db))
	if err != nil {
		return nil, provider.Permanent("invalid configuration", err)
	}
	cfg.MaxConns, cfg.MinConns = int32(req.Concurrency), int32(req.Concurrency)
	cfg.ConnConfig.RuntimeParams["statement_timeout"] = "30s"
	cfg.ConnConfig.RuntimeParams["default_transaction_read_only"] = "on"
	cfg.ConnConfig.RuntimeParams["application_name"] = "aetherion-bench"
	cfg.ConnConfig.DialFunc = netguard.DialContext
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, classify("connect", err)
	}
	defer pool.Close()
	var version string
	if err := pool.QueryRow(ctx, `SELECT current_setting('server_version')`).Scan(&version); err != nil {
		return nil, classify("connect", err)
	}
	// Check the statement once so a typo fails fast instead of producing a run of errors.
	if err := readOnly(ctx, pool, sql); err != nil {
		return nil, provider.Business("the statement failed before the run: %v", err)
	}
	target := fmt.Sprintf("postgresql://%s:%d/%s", pc.host, pc.port, db)
	op := func(ctx context.Context) error { return readOnly(ctx, pool, sql) }
	if req.Workload == "select1" {
		op = func(ctx context.Context) error {
			var one int
			return pool.QueryRow(ctx, "SELECT 1").Scan(&one)
		}
	}
	res, err := bench.Run(ctx, req, target, "PostgreSQL "+version, op)
	if res != nil && req.Workload == "query" {
		res.Notes = append(res.Notes, "each operation is BEGIN READ ONLY, the query with every row read, COMMIT")
	}
	return res, err
}

func readOnly(ctx context.Context, pool *pgxpool.Pool, sql string) error {
	return pgx.BeginTxFunc(ctx, pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, sql)
		if err != nil {
			return err
		}
		for rows.Next() {
		}
		rows.Close()
		return rows.Err()
	})
}
