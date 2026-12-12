// Package quota enforces per-organization limits set by platform operators (CAP-FIN-005):
// how many connections, secrets and live workspaces an organization may have, how much
// backup storage it may hold, and how many of its jobs may run at once. Organizations can
// see their quotas and usage but never change them.
package quota

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/jackc/pgx/v5"
)

// Kinds are the limited resources.
var Kinds = []string{"connections", "secrets", "workspaces", "backup_storage_bytes", "concurrent_jobs"}

var usageSQL = map[string]string{
	"connections":          `SELECT count(*) FROM connections WHERE tenant_id=$1`,
	"secrets":              `SELECT count(*) FROM secrets WHERE tenant_id=$1`,
	"workspaces":           `SELECT count(*) FROM workspaces WHERE tenant_id=$1 AND status NOT IN ('deleted','failed')`,
	"backup_storage_bytes": `SELECT coalesce(sum(size_bytes),0)::bigint FROM backups WHERE tenant_id=$1 AND status <> 'expired' AND size_bytes IS NOT NULL`,
	"concurrent_jobs":      `SELECT count(*) FROM jobs WHERE tenant_id=$1 AND status='leased' AND lease_expires_at >= now()`,
}

// Exceeded is returned when an operation would go over a quota.
type Exceeded struct {
	Kind         string
	Limit, Usage int64
}

func (e *Exceeded) Error() string {
	return fmt.Sprintf("quota exceeded: %s limit is %d (in use: %d); ask a platform operator to raise it", e.Kind, e.Limit, e.Usage)
}

// IsExceeded reports whether err is a quota refusal.
func IsExceeded(err error) bool {
	var e *Exceeded
	return errors.As(err, &e)
}

// Limit returns the tenant's limit for kind, or -1 without one.
func Limit(ctx context.Context, tx pgx.Tx, tenantID, kind string) (int64, error) {
	var l int64
	err := tx.QueryRow(ctx, `SELECT limit_value FROM org_quotas WHERE tenant_id=$1 AND kind=$2`, tenantID, kind).Scan(&l)
	if errors.Is(err, pgx.ErrNoRows) {
		return -1, nil
	}
	return l, err
}

// Usage returns current consumption of kind.
func Usage(ctx context.Context, tx pgx.Tx, tenantID, kind string) (int64, error) {
	q, ok := usageSQL[kind]
	if !ok {
		return 0, fmt.Errorf("unknown quota kind %q", kind)
	}
	var n int64
	err := tx.QueryRow(ctx, q, tenantID).Scan(&n)
	return n, err
}

// Check refuses adding add units of kind when that would exceed the tenant's limit. It
// serializes checks per tenant and kind for the rest of the transaction, so concurrent
// creations cannot both slip under the limit.
func Check(ctx context.Context, tx pgx.Tx, tenantID, kind string, add int64) error {
	limit, err := Limit(ctx, tx, tenantID, kind)
	if err != nil || limit < 0 {
		return err
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "quota:"+tenantID+":"+kind); err != nil {
		return err
	}
	used, err := Usage(ctx, tx, tenantID, kind)
	if err != nil {
		return err
	}
	if used+add > limit {
		return &Exceeded{Kind: kind, Limit: limit, Usage: used}
	}
	return nil
}

// Remaining returns how many units of kind are left (-1: unlimited).
func Remaining(ctx context.Context, tx pgx.Tx, tenantID, kind string) (int64, error) {
	limit, err := Limit(ctx, tx, tenantID, kind)
	if err != nil || limit < 0 {
		return -1, err
	}
	used, err := Usage(ctx, tx, tenantID, kind)
	if err != nil {
		return 0, err
	}
	return max(0, limit-used), nil
}

// Entry is one quota with its usage.
type Entry struct {
	Kind  string `json:"kind"`
	Limit *int64 `json:"limit"` // null: unlimited
	Usage int64  `json:"usage"`
	SetBy string `json:"set_by,omitempty"`
}

// List returns every kind with its limit (if any) and usage.
func List(ctx context.Context, tx pgx.Tx, tenantID string) ([]Entry, error) {
	out := make([]Entry, 0, len(Kinds))
	for _, k := range Kinds {
		e := Entry{Kind: k}
		var l int64
		var by string
		err := tx.QueryRow(ctx, `SELECT limit_value, set_by FROM org_quotas WHERE tenant_id=$1 AND kind=$2`, tenantID, k).Scan(&l, &by)
		if err == nil {
			e.Limit, e.SetBy = &l, by
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return nil, err
		}
		if e.Usage, err = Usage(ctx, tx, tenantID, k); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, nil
}

// Set replaces a tenant's quotas: a nil value removes the limit. System transactions only.
func Set(ctx context.Context, tx pgx.Tx, tenantID, actor string, limits map[string]*int64) error {
	for k, v := range limits {
		if !slices.Contains(Kinds, k) {
			return fmt.Errorf("unknown quota kind %q", k)
		}
		if v == nil {
			if _, err := tx.Exec(ctx, `DELETE FROM org_quotas WHERE tenant_id=$1 AND kind=$2`, tenantID, k); err != nil {
				return err
			}
			continue
		}
		if *v < 0 {
			return fmt.Errorf("%s: a limit cannot be negative", k)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO org_quotas(tenant_id,kind,limit_value,set_by) VALUES ($1,$2,$3,$4)
			ON CONFLICT (tenant_id,kind) DO UPDATE SET limit_value=$3, set_by=$4, set_at=now()`, tenantID, k, *v, actor); err != nil {
			return err
		}
	}
	return nil
}
