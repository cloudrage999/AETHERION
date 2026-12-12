package inventory

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
)

// Certificate is one discovered TLS certificate with its expiry computed now (CAP-INF-013).
type Certificate struct {
	EntityID     string    `json:"entity_id"`
	ConnectionID *string   `json:"connection_id,omitempty"`
	Provider     string    `json:"provider"`
	CommonName   string    `json:"common_name"`
	DNSNames     []string  `json:"dns_names"`
	Serial       string    `json:"serial"`
	Issuer       string    `json:"issuer"`
	NotAfter     time.Time `json:"not_after"`
	DaysLeft     int       `json:"days_left"`
	Revoked      bool      `json:"revoked"`
	State        string    `json:"state"` // expired | expiring | ok | revoked
}

// CertificateReport lists certificates by expiry.
type CertificateReport struct {
	WithinDays int            `json:"within_days"`
	Counts     map[string]int `json:"counts"`
	Items      []Certificate  `json:"items"`
}

// Certificates returns the organization's discovered certificates, soonest expiry first.
// expiring means within withinDays; with onlyAttention, ok and revoked ones are left out.
func Certificates(ctx context.Context, tx pgx.Tx, withinDays int, onlyAttention bool, now time.Time) (*CertificateReport, error) {
	rows, err := tx.Query(ctx, `SELECT id::text, connection_id::text, provider, attrs FROM entities
		WHERE type='tls.certificate' AND lifecycle_state<>'missing' AND attrs ? 'not_after'
		ORDER BY attrs->>'not_after' LIMIT 5000`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	rep := &CertificateReport{WithinDays: withinDays, Counts: map[string]int{"expired": 0, "expiring": 0, "ok": 0, "revoked": 0}, Items: []Certificate{}}
	for rows.Next() {
		var c Certificate
		var raw []byte
		if err := rows.Scan(&c.EntityID, &c.ConnectionID, &c.Provider, &raw); err != nil {
			return nil, err
		}
		var a struct {
			CommonName string   `json:"common_name"`
			DNSNames   []string `json:"dns_names"`
			Serial     string   `json:"serial"`
			Issuer     string   `json:"issuer"`
			NotAfter   string   `json:"not_after"`
			Revoked    bool     `json:"revoked"`
		}
		if json.Unmarshal(raw, &a) != nil {
			continue
		}
		na, err := time.Parse(time.RFC3339, a.NotAfter)
		if err != nil {
			continue
		}
		c.CommonName, c.DNSNames, c.Serial, c.Issuer, c.NotAfter, c.Revoked = a.CommonName, a.DNSNames, a.Serial, a.Issuer, na, a.Revoked
		if c.DNSNames == nil {
			c.DNSNames = []string{}
		}
		c.DaysLeft = int(na.Sub(now).Hours() / 24)
		switch {
		case c.Revoked:
			c.State = "revoked"
		case !now.Before(na):
			c.State = "expired"
		case na.Sub(now) <= time.Duration(withinDays)*24*time.Hour:
			c.State = "expiring"
		default:
			c.State = "ok"
		}
		rep.Counts[c.State]++
		if onlyAttention && (c.State == "ok" || c.State == "revoked") {
			continue
		}
		rep.Items = append(rep.Items, c)
	}
	return rep, rows.Err()
}
