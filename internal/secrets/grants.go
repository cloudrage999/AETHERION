package secrets

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/platform/db"
)

// Shared references (env:, vault:, plugin:) read stores that belong to the installation. An
// organization may use one only if a platform administrator granted it, because the same store
// can hold other organizations' credentials.

// Shared reports whether ref points at an installation-wide store.
func Shared(ref string) bool {
	kind, _, _ := strings.Cut(ref, ":")
	return kind == "env" || kind == "vault" || kind == "plugin"
}

// NotGrantedError says that an organization may not use a shared reference.
type NotGrantedError struct{ Ref string }

func (e *NotGrantedError) Error() string {
	return "secret reference " + e.Ref + " belongs to the installation and is not allowed for this organization; store the secret here (local:) or ask a platform administrator to allow the reference"
}

// Grant allows an organization the shared references that match Pattern: one exact reference, or
// a prefix ending in *.
type Grant struct {
	ID        string    `json:"id"`
	Org       string    `json:"org"`
	Pattern   string    `json:"pattern"`
	Reason    string    `json:"reason"`
	GrantedBy string    `json:"granted_by"`
	CreatedAt time.Time `json:"created_at"`
}

// SharedPatterns allow every shared reference: for the organization that runs the installation.
var SharedPatterns = []string{"env:*", "vault:*", "plugin:*"}

// ValidPattern reports whether p can be granted.
func ValidPattern(p string) bool {
	if !Shared(p) || len(p) > 512 {
		return false
	}
	prefix, wild := strings.CutSuffix(p, "*")
	if wild {
		return !strings.ContainsAny(prefix, "* ") && !strings.Contains(prefix, "..")
	}
	return ValidRef(p)
}

func matches(pattern, ref string) bool {
	if prefix, wild := strings.CutSuffix(pattern, "*"); wild {
		return strings.HasPrefix(ref, prefix)
	}
	return pattern == ref
}

// CheckRef returns a *NotGrantedError when the organization may not use ref. tx must be able to
// read the organization's rows.
func CheckRef(ctx context.Context, tx pgx.Tx, tenantID, ref string) error {
	if !Shared(ref) {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT pattern FROM secret_ref_grants WHERE tenant_id=$1`, tenantID)
	if err != nil {
		return err
	}
	patterns, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, p := range patterns {
		if matches(p, ref) {
			return nil
		}
	}
	return &NotGrantedError{ref}
}

func (s *Service) checkShared(ctx context.Context, tenantID, ref string) error {
	if s.SharedAllowed != nil {
		return s.SharedAllowed(ctx, tenantID, ref)
	}
	return s.DB.InTenant(ctx, tenantID, func(tx pgx.Tx) error { return CheckRef(ctx, tx, tenantID, ref) })
}

// ListGrants lists the grants visible in tx (all in a system tx), optionally of one organization.
func ListGrants(ctx context.Context, tx pgx.Tx, orgSlug string) ([]Grant, error) {
	rows, err := tx.Query(ctx, `SELECT g.id::text,o.slug,g.pattern,g.reason,g.granted_by,g.created_at FROM secret_ref_grants g
		JOIN organizations o ON o.id=g.tenant_id WHERE ($1='' OR o.slug=$1) ORDER BY o.slug, g.pattern LIMIT 1000`, orgSlug)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Grant, error) {
		var g Grant
		err := r.Scan(&g.ID, &g.Org, &g.Pattern, &g.Reason, &g.GrantedBy, &g.CreatedAt)
		return g, err
	})
}

// AddGrant allows pattern for an organization (system tx).
func AddGrant(ctx context.Context, tx pgx.Tx, tenantID, pattern, reason, by string) error {
	if !ValidPattern(pattern) {
		return fmt.Errorf("invalid pattern %q", pattern)
	}
	_, err := tx.Exec(ctx, `INSERT INTO secret_ref_grants(tenant_id,pattern,reason,granted_by) VALUES ($1,$2,$3,$4)
		ON CONFLICT (tenant_id,pattern) DO UPDATE SET reason=EXCLUDED.reason, granted_by=EXCLUDED.granted_by`, tenantID, pattern, reason, by)
	return err
}

// RemoveGrant deletes a grant and returns whose it was and what it allowed (system tx).
func RemoveGrant(ctx context.Context, tx pgx.Tx, id string) (tenantID, pattern string, err error) {
	err = tx.QueryRow(ctx, `DELETE FROM secret_ref_grants WHERE id=$1 RETURNING tenant_id::text, pattern`, id).Scan(&tenantID, &pattern)
	return tenantID, pattern, db.NotFound(err)
}
