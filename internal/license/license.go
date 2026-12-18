// Package license stores the installation's subscription (CAP-ADM-005, non-billing) and
// reports it against live usage. The document format is pkg/license. A subscription never
// switches features off.
package license

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
	lic "github.com/aetherion/aetherion/pkg/license"
)

// Service stores and reports the installation's license.
type Service struct {
	DB      *db.DB
	Trusted []ed25519.PublicKey
	Now     func() time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Install verifies and activates a document; an expired one is refused.
func (s *Service) Install(ctx context.Context, actor string, doc []byte) (*lic.Status, error) {
	l, err := lic.Verify(doc, s.Trusted)
	if err != nil {
		return nil, err
	}
	if !s.now().Before(l.ExpiresAt) {
		return nil, lic.Invalid("the license expired on %s", l.ExpiresAt.UTC().Format("2006-01-02"))
	}
	var d lic.Document
	_ = json.Unmarshal(doc, &d)
	err = s.DB.System(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE platform_licenses SET removed_by=$1, removed_at=now() WHERE removed_at IS NULL`, actor); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO platform_licenses(id,license_id,customer,edition,expires_at,key_id,document,installed_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
			ids.New(), l.ID, l.Customer, l.Edition, l.ExpiresAt, d.KeyID, string(doc), actor)
		return err
	})
	if err != nil {
		return nil, err
	}
	return s.Status(ctx)
}

// Remove deactivates the installed license (back to community use).
func (s *Service) Remove(ctx context.Context, actor string) (*lic.Status, error) {
	if err := s.DB.System(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE platform_licenses SET removed_by=$1, removed_at=now() WHERE removed_at IS NULL`, actor)
		return err
	}); err != nil {
		return nil, err
	}
	return s.Status(ctx)
}

// Status re-verifies the active document (keys may have been rotated out) and measures usage.
func (s *Service) Status(ctx context.Context) (*lic.Status, error) {
	var doc *string
	var u lic.Usage
	var hist []lic.Record
	err := s.DB.System(ctx, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT document FROM platform_licenses WHERE removed_at IS NULL ORDER BY installed_at DESC LIMIT 1`).Scan(&doc); err != nil && err != pgx.ErrNoRows {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM organizations), (SELECT count(*) FROM users WHERE disabled_at IS NULL),
			(SELECT count(*) FROM connections WHERE status <> 'retired'), (SELECT count(*) FROM workers WHERE status='active')`).Scan(&u.Orgs, &u.Users, &u.Connections, &u.Workers); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT id,license_id,customer,edition,expires_at,key_id,installed_by,installed_at,removed_by,removed_at FROM platform_licenses ORDER BY installed_at DESC LIMIT 20`)
		if err != nil {
			return err
		}
		hist, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (lic.Record, error) {
			var h lic.Record
			err := r.Scan(&h.ID, &h.LicenseID, &h.Customer, &h.Edition, &h.ExpiresAt, &h.KeyID, &h.InstalledBy, &h.InstalledAt, &h.RemovedBy, &h.RemovedAt)
			return h, err
		})
		return err
	})
	if err != nil {
		return nil, err
	}
	var l *lic.License
	var warn string
	keyID := ""
	if doc != nil {
		var d lic.Document
		_ = json.Unmarshal([]byte(*doc), &d)
		keyID = d.KeyID
		if l, err = lic.Verify([]byte(*doc), s.Trusted); err != nil {
			warn = "the installed license no longer verifies (" + err.Error() + "); treated as community use"
			l = nil
		}
	}
	st := lic.Evaluate(l, u, s.now())
	if l != nil {
		st.KeyID = keyID
	}
	if warn != "" {
		st.Warnings = append(st.Warnings, warn)
	}
	if hist == nil {
		hist = []lic.Record{}
	}
	st.History = hist
	return &st, nil
}
