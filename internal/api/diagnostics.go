package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"runtime"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/platform/httpx"
	"github.com/aetherion/aetherion/internal/platform/logx"
)

// diagnostics returns a support bundle for the organisation (CAP-ADM-004): versions,
// redacted configuration, migrations, database and queue health, connection status,
// recent failures. It never contains secrets: the bundle is scanned for every configured
// secret value before it is served, and refused if one is found.
func (s *Server) diagnostics(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.OrgAdmin)
	if t == nil {
		return
	}
	b := map[string]any{
		"format":       "aetherion.diagnostics/v1",
		"generated_at": time.Now().UTC(),
		"organization": map[string]any{"id": t.Org.ID, "slug": t.Org.Slug, "cell_id": t.Org.CellID},
		"build":        map[string]any{"version": Version, "go": runtime.Version(), "os": runtime.GOOS, "arch": runtime.GOARCH},
		"runtime":      map[string]any{"goroutines": runtime.NumGoroutine(), "cpus": runtime.NumCPU()},
		"config": map[string]any{
			"cell_id": s.Cfg.CellID, "cell_region": s.Cfg.CellRegion, "db_max_conns": s.Cfg.DBMaxConns,
			"session_ttl": s.Cfg.SessionTTL.String(), "rate_limit_per_min": s.Cfg.RateLimitPerMin, "max_in_flight": s.Cfg.MaxInFlight,
			"ai_enabled": s.Cfg.AIEnabled, "demo_seed": s.Cfg.DemoSeed, "allowed_origins": s.Cfg.AllowedOrigins,
			"worker_token_set": s.Cfg.WorkerToken != "", "master_key_set": len(s.Cfg.MasterKey) > 0,
			"database_url": "[redacted]",
		},
	}
	pool := s.DB.Pool.Stat()
	b["db_pool"] = map[string]any{"total": pool.TotalConns(), "idle": pool.IdleConns(), "acquired": pool.AcquiredConns(), "max": pool.MaxConns()}
	err := s.tx(r, t, func(tx pgx.Tx) error {
		ctx := r.Context()
		var pgVersion string
		var dbSize int64
		if err := tx.QueryRow(ctx, `SELECT version(), pg_database_size(current_database())`).Scan(&pgVersion, &dbSize); err != nil {
			return err
		}
		b["database"] = map[string]any{"server": pgVersion, "size_bytes": dbSize}
		var migs []string
		rows, err := tx.Query(ctx, `SELECT version FROM schema_migrations ORDER BY version`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var v string
			if err := rows.Scan(&v); err != nil {
				rows.Close()
				return err
			}
			migs = append(migs, v)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		b["migrations"] = migs
		q := func(name, sql string) error {
			rows, err := tx.Query(ctx, sql)
			if err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			out := []map[string]any{}
			for rows.Next() {
				vals, err := rows.Values()
				if err != nil {
					rows.Close()
					return err
				}
				m := map[string]any{}
				for i, f := range rows.FieldDescriptions() {
					m[f.Name] = vals[i]
				}
				out = append(out, m)
			}
			rows.Close()
			b[name] = out
			return rows.Err()
		}
		for name, sql := range map[string]string{
			"jobs_by_status":    `SELECT kind, status, count(*) AS n FROM jobs GROUP BY 1,2 ORDER BY 1,2`,
			"dead_letters":      `SELECT kind, error_class, COALESCE(error_code,'') AS code, count(*) AS n FROM jobs WHERE status='failed' AND replayed_at IS NULL AND kind<>'connection.test' GROUP BY 1,2,3`,
			"workers_seen":      `SELECT lease_owner AS worker, max(lease_expires_at) AS last_lease, count(*) AS jobs FROM jobs WHERE lease_owner IS NOT NULL AND created_at > now() - interval '24 hours' GROUP BY 1`,
			"connections":       `SELECT name, provider, status, management_mode, last_discovery_at, left(COALESCE(last_error,''),300) AS last_error FROM connections ORDER BY name`,
			"outbox":            `SELECT count(*) FILTER (WHERE delivered_at IS NULL) AS pending, max(attempts) AS max_attempts, min(occurred_at) FILTER (WHERE delivered_at IS NULL) AS oldest_pending FROM outbox`,
			"changes_by_status": `SELECT status, count(*) AS n FROM change_requests GROUP BY 1 ORDER BY 1`,
			"recent_failures":   `SELECT ts, action, target, outcome FROM audit_log WHERE outcome <> 'success' ORDER BY seq DESC LIMIT 25`,
			"environments":      `SELECT status, count(*) AS n FROM environments GROUP BY 1`,
		} {
			if err := q(name, sql); err != nil {
				return err
			}
		}
		_, err = audit.Append(ctx, tx, t.Org.ID, t.Org.CellID, audit.Entry{Actor: t.actor(), ActorKind: "user", Action: "diagnostics.export",
			Target: "org:" + t.Org.Slug, Outcome: "success", RequestID: logx.RequestID(ctx)})
		return err
	})
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	out, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	for _, secret := range [][]byte{[]byte(s.Cfg.WorkerToken), s.Cfg.MasterKey, []byte(s.Cfg.BootstrapPass), []byte(s.Cfg.DatabaseURL)} {
		if len(secret) >= 8 && bytes.Contains(out, secret) {
			httpx.Fail(w, r, httpx.Errorf(500, "diagnostics_refused", "the bundle contained a configured secret and was not served"))
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="aetherion-diagnostics-%s-%s.json"`, t.Org.Slug, time.Now().UTC().Format("20060102T150405Z")))
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(out)
}
