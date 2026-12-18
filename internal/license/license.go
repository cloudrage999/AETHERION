// Package license manages the installation's subscription (CAP-ADM-005, non-billing):
// a support subscription document signed with Ed25519 by the issuer, installed by a platform
// administrator, and reported against live usage. AETHERION is Apache-2.0 software, so a
// license never switches features off: an expired or exceeded subscription produces warnings
// for the administrators and nothing else. No payment data is involved.
package license

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
)

// Format is the document format this version reads.
const Format = "aetherion.license/v1"

// Limits are the subscribed amounts; zero means not limited.
type Limits struct {
	Orgs        int `json:"orgs,omitempty"`
	Users       int `json:"users,omitempty"`
	Connections int `json:"connections,omitempty"`
	Workers     int `json:"workers,omitempty"`
}

// License is the signed content.
type License struct {
	ID        string    `json:"id"`
	Customer  string    `json:"customer"`
	Edition   string    `json:"edition"`
	Support   string    `json:"support,omitempty"` // e.g. business-hours, 24x7
	IssuedAt  time.Time `json:"issued_at"`
	NotBefore time.Time `json:"not_before"`
	ExpiresAt time.Time `json:"expires_at"`
	Limits    Limits    `json:"limits"`
	Features  []string  `json:"features,omitempty"` // support entitlements, informational
	Notes     string    `json:"notes,omitempty"`
}

// Document is the signed file.
type Document struct {
	Format    string          `json:"format"`
	License   json.RawMessage `json:"license"`
	KeyID     string          `json:"key_id"`
	Signature string          `json:"signature"`
}

// KeyID is the short identifier of a public key: the first 16 hex digits of its SHA-256.
func KeyID(pub ed25519.PublicKey) string {
	s := sha256.Sum256(pub)
	return hex.EncodeToString(s[:8])
}

var idRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$`)

// Sign produces a signed document.
func Sign(l License, key ed25519.PrivateKey) ([]byte, error) {
	if err := l.check(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(l)
	if err != nil {
		return nil, err
	}
	doc := Document{Format: Format, License: raw, KeyID: KeyID(key.Public().(ed25519.PublicKey)),
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(key, raw))}
	return json.MarshalIndent(doc, "", "  ")
}

func (l License) check() error {
	switch {
	case !idRe.MatchString(l.ID):
		return errors.New("id must be 3-64 letters, digits, dots, dashes or underscores")
	case l.Customer == "" || len(l.Customer) > 200:
		return errors.New("customer is required")
	case l.Edition == "" || len(l.Edition) > 60:
		return errors.New("edition is required")
	case l.ExpiresAt.IsZero() || !l.ExpiresAt.After(l.NotBefore):
		return errors.New("expires_at must be after not_before")
	case l.Limits.Orgs < 0 || l.Limits.Users < 0 || l.Limits.Connections < 0 || l.Limits.Workers < 0:
		return errors.New("limits must not be negative")
	}
	return nil
}

// ErrInvalid wraps every reason a document is refused.
var ErrInvalid = errors.New("invalid license")

func invalid(f string, a ...any) error { return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(f, a...)) }

// Verify checks the signature against the trusted keys and decodes the license. It does not
// judge dates: Status does.
func Verify(b []byte, trusted []ed25519.PublicKey) (*License, error) {
	if len(b) > 64<<10 {
		return nil, invalid("document larger than 64 KiB")
	}
	var d Document
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		return nil, invalid("not a license document: %v", err)
	}
	if d.Format != Format {
		return nil, invalid("format %q is not %s", d.Format, Format)
	}
	if len(trusted) == 0 {
		return nil, invalid("no license signing keys are trusted by this installation (AETHER_LICENSE_PUBKEYS)")
	}
	sig, err := base64.StdEncoding.DecodeString(d.Signature)
	if err != nil {
		return nil, invalid("signature is not base64")
	}
	i := slices.IndexFunc(trusted, func(k ed25519.PublicKey) bool { return KeyID(k) == d.KeyID })
	if i < 0 {
		return nil, invalid("signed by key %s, which is not trusted", d.KeyID)
	}
	// The signature covers the compact form, so re-indenting the file does not break it.
	var compact bytes.Buffer
	if err := json.Compact(&compact, d.License); err != nil {
		return nil, invalid("license content is not JSON")
	}
	if !ed25519.Verify(trusted[i], compact.Bytes(), sig) {
		return nil, invalid("the signature does not verify: the license was changed after signing")
	}
	var l License
	if err := json.Unmarshal(compact.Bytes(), &l); err != nil {
		return nil, invalid("license content: %v", err)
	}
	if err := l.check(); err != nil {
		return nil, invalid("%v", err)
	}
	return &l, nil
}

// Usage is what the installation uses now.
type Usage struct {
	Orgs        int `json:"orgs"`
	Users       int `json:"users"`
	Connections int `json:"connections"`
	Workers     int `json:"workers"`
}

// Status is the license state as administrators see it.
type Status struct {
	State     string    `json:"state"` // community, valid, expiring, expired, not_yet_valid
	License   *License  `json:"license,omitempty"`
	KeyID     string    `json:"key_id,omitempty"`
	DaysLeft  *int      `json:"days_left,omitempty"`
	Usage     Usage     `json:"usage"`
	Warnings  []string  `json:"warnings"`
	Enforced  bool      `json:"enforced"` // always false: subscriptions never switch features off
	CheckedAt time.Time `json:"checked_at"`
	History   []Record  `json:"history"`
}

// Evaluate computes the state of a license against usage at a time.
func Evaluate(l *License, u Usage, now time.Time) Status {
	st := Status{State: "community", Usage: u, Warnings: []string{}, CheckedAt: now.UTC()}
	if l == nil {
		return st
	}
	st.License = l
	days := int(l.ExpiresAt.Sub(now).Hours() / 24)
	st.DaysLeft = &days
	switch {
	case now.Before(l.NotBefore):
		st.State = "not_yet_valid"
		st.Warnings = append(st.Warnings, "the subscription starts on "+l.NotBefore.UTC().Format("2006-01-02"))
	case !now.Before(l.ExpiresAt):
		st.State = "expired"
		st.Warnings = append(st.Warnings, "the subscription expired on "+l.ExpiresAt.UTC().Format("2006-01-02")+"; support entitlements have ended, the software keeps working")
	case l.ExpiresAt.Sub(now) < 30*24*time.Hour:
		st.State = "expiring"
		st.Warnings = append(st.Warnings, fmt.Sprintf("the subscription expires in %d days", days))
	default:
		st.State = "valid"
	}
	over := func(name string, used, limit int) {
		if limit > 0 && used > limit {
			st.Warnings = append(st.Warnings, fmt.Sprintf("%s: %d in use, %d subscribed", name, used, limit))
		}
	}
	over("organizations", u.Orgs, l.Limits.Orgs)
	over("users", u.Users, l.Limits.Users)
	over("connections", u.Connections, l.Limits.Connections)
	over("workers", u.Workers, l.Limits.Workers)
	return st
}

// Record is one installed license in the history.
type Record struct {
	ID          string     `json:"id"`
	LicenseID   string     `json:"license_id"`
	Customer    string     `json:"customer"`
	Edition     string     `json:"edition"`
	ExpiresAt   time.Time  `json:"expires_at"`
	KeyID       string     `json:"key_id"`
	InstalledBy string     `json:"installed_by"`
	InstalledAt time.Time  `json:"installed_at"`
	RemovedBy   *string    `json:"removed_by,omitempty"`
	RemovedAt   *time.Time `json:"removed_at,omitempty"`
}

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
func (s *Service) Install(ctx context.Context, actor string, doc []byte) (*Status, error) {
	l, err := Verify(doc, s.Trusted)
	if err != nil {
		return nil, err
	}
	if !s.now().Before(l.ExpiresAt) {
		return nil, invalid("the license expired on %s", l.ExpiresAt.UTC().Format("2006-01-02"))
	}
	var d Document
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
func (s *Service) Remove(ctx context.Context, actor string) (*Status, error) {
	if err := s.DB.System(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE platform_licenses SET removed_by=$1, removed_at=now() WHERE removed_at IS NULL`, actor)
		return err
	}); err != nil {
		return nil, err
	}
	return s.Status(ctx)
}

// Status re-verifies the active document (keys may have been rotated out) and measures usage.
func (s *Service) Status(ctx context.Context) (*Status, error) {
	var doc *string
	var u Usage
	var hist []Record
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
		hist, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Record, error) {
			var h Record
			err := r.Scan(&h.ID, &h.LicenseID, &h.Customer, &h.Edition, &h.ExpiresAt, &h.KeyID, &h.InstalledBy, &h.InstalledAt, &h.RemovedBy, &h.RemovedAt)
			return h, err
		})
		return err
	})
	if err != nil {
		return nil, err
	}
	var l *License
	var warn string
	keyID := ""
	if doc != nil {
		var d Document
		_ = json.Unmarshal([]byte(*doc), &d)
		keyID = d.KeyID
		if l, err = Verify([]byte(*doc), s.Trusted); err != nil {
			warn = "the installed license no longer verifies (" + err.Error() + "); treated as community use"
			l = nil
		}
	}
	st := Evaluate(l, u, s.now())
	if l != nil {
		st.KeyID = keyID
	}
	if warn != "" {
		st.Warnings = append(st.Warnings, warn)
	}
	if hist == nil {
		hist = []Record{}
	}
	st.History = hist
	return &st, nil
}
