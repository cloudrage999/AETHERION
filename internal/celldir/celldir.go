// Package celldir is the cell directory of a global management plane (CAP-DPL-007, CAP-DPL-008).
//
// A cell is a complete AETHERION installation with its own database, master key and workers.
// Managed cells are run by the operator of the global plane; customer-controlled cells run in a
// customer's own infrastructure. Either way the cell reports outbound: it posts a summary to
// the global plane with its own token, and the global plane never connects into a cell or runs
// anything there. The summary holds no tenant data: organization slugs (for routing users to
// their cell), version, readiness and counts.
package celldir

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Error is a request error with an HTTP status.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func bad(f string, a ...any) error { return &Error{400, fmt.Sprintf(f, a...)} }

var (
	idRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)
	slugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
)

// StaleAfter is how long without a report before a cell shows as stale.
const StaleAfter = 5 * time.Minute

// Cell is one directory entry.
type Cell struct {
	ID           string          `json:"id"`
	Name         string          `json:"name"`
	Kind         string          `json:"kind"`
	Region       string          `json:"region"`
	Residency    []string        `json:"residency"`
	PublicURL    string          `json:"public_url"`
	Status       string          `json:"status"`
	Health       string          `json:"health"` // reporting | stale | never_reported | retired | degraded
	LastReport   json.RawMessage `json:"last_report,omitempty"`
	LastReportAt *time.Time      `json:"last_report_at,omitempty"`
	ReportCount  int64           `json:"report_count"`
	Orgs         int             `json:"orgs"`
	CreatedAt    time.Time       `json:"created_at"`
}

// CellInput registers a cell.
type CellInput struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Kind      string   `json:"kind"`
	Region    string   `json:"region"`
	Residency []string `json:"residency"`
	PublicURL string   `json:"public_url"`
}

func hash(tok string) string { s := sha256.Sum256([]byte(tok)); return hex.EncodeToString(s[:]) }

func newToken() string {
	b := make([]byte, 32)
	rand.Read(b) //nolint:errcheck
	return "aethcell_" + hex.EncodeToString(b)
}

// Register adds a cell and returns its report token, shown once.
func Register(ctx context.Context, tx pgx.Tx, actor string, in CellInput) (*Cell, string, error) {
	if !idRe.MatchString(in.ID) {
		return nil, "", bad("id must be a lowercase name (letters, digits, -)")
	}
	if in.Kind != "managed" && in.Kind != "customer" {
		return nil, "", bad("kind must be managed or customer")
	}
	u, err := url.Parse(in.PublicURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") {
		return nil, "", bad("public_url must be the cell's https:// address")
	}
	if strings.TrimSpace(in.Name) == "" {
		in.Name = in.ID
	}
	for i, r := range in.Residency {
		in.Residency[i] = strings.ToLower(strings.TrimSpace(r))
	}
	tok := newToken()
	if in.Residency == nil {
		in.Residency = []string{}
	}
	_, err = tx.Exec(ctx, `INSERT INTO directory_cells (id, name, kind, region, residency, public_url, token_hash, created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		in.ID, in.Name, in.Kind, in.Region, in.Residency, strings.TrimRight(in.PublicURL, "/"), hash(tok), actor)
	if err != nil {
		if strings.Contains(err.Error(), "duplicate key") {
			return nil, "", &Error{409, "cell " + in.ID + " is already registered"}
		}
		return nil, "", err
	}
	c, err := Get(ctx, tx, in.ID)
	return c, tok, err
}

const cols = `id, name, kind, region, residency, public_url, status, last_report, last_report_at, report_count, created_at,
	(SELECT count(*) FROM directory_routes r WHERE r.cell_id = directory_cells.id)`

func scan(row pgx.Row, now time.Time) (*Cell, error) {
	var c Cell
	var rep []byte
	var orgs int
	if err := row.Scan(&c.ID, &c.Name, &c.Kind, &c.Region, &c.Residency, &c.PublicURL, &c.Status, &rep, &c.LastReportAt, &c.ReportCount, &c.CreatedAt, &orgs); err != nil {
		return nil, err
	}
	c.LastReport, c.Orgs = rep, orgs
	switch {
	case c.Status == "retired":
		c.Health = "retired"
	case c.LastReportAt == nil:
		c.Health = "never_reported"
	case now.Sub(*c.LastReportAt) > StaleAfter:
		c.Health = "stale"
	default:
		c.Health = "reporting"
		var r struct {
			Ready bool `json:"ready"`
		}
		if json.Unmarshal(rep, &r) == nil && !r.Ready {
			c.Health = "degraded"
		}
	}
	return &c, nil
}

// Get reads one cell.
func Get(ctx context.Context, tx pgx.Tx, id string) (*Cell, error) {
	c, err := scan(tx.QueryRow(ctx, `SELECT `+cols+` FROM directory_cells WHERE id=$1`, id), time.Now())
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, &Error{404, "cell not found"}
	}
	return c, err
}

// List reads every cell with its health.
func List(ctx context.Context, tx pgx.Tx) ([]Cell, error) {
	rows, err := tx.Query(ctx, `SELECT `+cols+` FROM directory_cells ORDER BY kind, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Cell{}
	now := time.Now()
	for rows.Next() {
		c, err := scan(rows, now)
		if err != nil {
			return nil, err
		}
		out = append(out, *c)
	}
	return out, rows.Err()
}

// Retire stops a cell from reporting and removes its routes.
func Retire(ctx context.Context, tx pgx.Tx, id string) (*Cell, error) {
	tag, err := tx.Exec(ctx, `UPDATE directory_cells SET status='retired' WHERE id=$1 AND status='active'`, id)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		if _, err := Get(ctx, tx, id); err != nil {
			return nil, err
		}
		return nil, &Error{409, "cell is already retired"}
	}
	if _, err := tx.Exec(ctx, `DELETE FROM directory_routes WHERE cell_id=$1`, id); err != nil {
		return nil, err
	}
	return Get(ctx, tx, id)
}

// Report is what a cell sends.
type Report struct {
	CellID        string    `json:"cell_id"`
	Version       string    `json:"version"`
	Ready         bool      `json:"ready"`
	Orgs          []string  `json:"orgs"`
	WorkersOnline int       `json:"workers_online"`
	GeneratedAt   time.Time `json:"generated_at"`
}

// Accept records a cell's report after checking its token. Organization routes follow the
// report: a slug another cell already reports is refused, so a cell cannot take over another
// cell's organizations.
func Accept(ctx context.Context, tx pgx.Tx, token string, r Report) (map[string]any, error) {
	if !idRe.MatchString(r.CellID) {
		return nil, bad("cell_id is required")
	}
	var th, status string
	var last *time.Time
	err := tx.QueryRow(ctx, `SELECT token_hash, status, nullif(last_report->>'generated_at','')::timestamptz FROM directory_cells WHERE id=$1 FOR UPDATE`, r.CellID).Scan(&th, &status, &last)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && subtle.ConstantTimeCompare([]byte(th), []byte(hash(token))) != 1) {
		return nil, &Error{401, "unknown cell or wrong token"}
	}
	if err != nil {
		return nil, err
	}
	if status == "retired" {
		return nil, &Error{403, "cell is retired"}
	}
	// A cell whose clock ran ahead and was set right may go on reporting.
	if last != nil && !last.After(time.Now()) && r.GeneratedAt.Before(*last) {
		return nil, &Error{409, "a newer report of this cell was already accepted"}
	}
	if !r.Ready {
		// The cell could not read its own database, so what it lists says nothing about what it
		// serves. It keeps its organizations: letting go of a name would let another cell take it.
		b, _ := json.Marshal(map[string]any{"version": r.Version, "ready": false, "workers_online": r.WorkersOnline, "generated_at": r.GeneratedAt})
		var n int
		if err := tx.QueryRow(ctx, `UPDATE directory_cells SET last_report=$2::jsonb || jsonb_build_object('orgs', (SELECT count(*) FROM directory_routes WHERE cell_id=$1)),
			last_report_at=now(), report_count=report_count+1 WHERE id=$1 RETURNING (last_report->>'orgs')::int`, r.CellID, b).Scan(&n); err != nil {
			return nil, err
		}
		return map[string]any{"accepted": true, "routes": n}, nil
	}
	if len(r.Orgs) > 10000 {
		return nil, bad("too many organizations in one report")
	}
	slices.Sort(r.Orgs)
	r.Orgs = slices.Compact(r.Orgs)
	for _, s := range r.Orgs {
		if !slugRe.MatchString(s) {
			return nil, bad("organization slug %q is not valid", s)
		}
	}
	var conflicts []string
	rows, err := tx.Query(ctx, `SELECT org_slug, cell_id FROM directory_routes WHERE org_slug = ANY($1) AND cell_id <> $2`, r.Orgs, r.CellID)
	if err != nil {
		return nil, err
	}
	taken := map[string]bool{}
	for rows.Next() {
		var s, c string
		if err := rows.Scan(&s, &c); err != nil {
			rows.Close()
			return nil, err
		}
		taken[s] = true
		conflicts = append(conflicts, s+" (reported by "+c+")")
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var mine []string
	for _, s := range r.Orgs {
		if !taken[s] {
			mine = append(mine, s)
		}
	}
	if mine == nil {
		mine = []string{}
	}
	if _, err := tx.Exec(ctx, `DELETE FROM directory_routes WHERE cell_id=$1 AND NOT (org_slug = ANY($2))`, r.CellID, mine); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO directory_routes (org_slug, cell_id) SELECT unnest($1::text[]), $2
		ON CONFLICT (org_slug) DO UPDATE SET updated_at = now() WHERE directory_routes.cell_id = EXCLUDED.cell_id`, mine, r.CellID); err != nil {
		return nil, err
	}
	// The routes table holds the slugs; the stored report keeps counts only.
	b, _ := json.Marshal(map[string]any{"version": r.Version, "ready": r.Ready, "workers_online": r.WorkersOnline, "orgs": len(mine), "generated_at": r.GeneratedAt})
	if _, err := tx.Exec(ctx, `UPDATE directory_cells SET last_report=$2, last_report_at=now(), report_count=report_count+1 WHERE id=$1`, r.CellID, b); err != nil {
		return nil, err
	}
	out := map[string]any{"accepted": true, "routes": len(mine)}
	if len(conflicts) > 0 {
		out["conflicts"] = conflicts
	}
	return out, nil
}

// RotateToken replaces a cell's report token. The old one stops working at once.
func RotateToken(ctx context.Context, tx pgx.Tx, id string) (string, error) {
	tok := newToken()
	tag, err := tx.Exec(ctx, `UPDATE directory_cells SET token_hash=$2 WHERE id=$1 AND status<>'retired'`, id, hash(tok))
	if err == nil && tag.RowsAffected() == 0 {
		err = &Error{404, "no such cell, or it is retired"}
	}
	return tok, err
}

// Route returns the cell that serves an organization.
func Route(ctx context.Context, tx pgx.Tx, slug string) (map[string]any, error) {
	if !slugRe.MatchString(slug) {
		return nil, bad("invalid organization")
	}
	var id, u, kind, status string
	err := tx.QueryRow(ctx, `SELECT c.id, c.public_url, c.kind, c.status FROM directory_routes r JOIN directory_cells c ON c.id = r.cell_id WHERE r.org_slug=$1`, slug).Scan(&id, &u, &kind, &status)
	if errors.Is(err, pgx.ErrNoRows) || status == "retired" {
		return nil, &Error{404, "no cell serves this organization"}
	}
	if err != nil {
		return nil, err
	}
	return map[string]any{"org": slug, "cell_id": id, "cell_kind": kind, "url": u + "/orgs/" + slug}, nil
}

// Event records an administrative change to the directory.
func Event(ctx context.Context, tx pgx.Tx, cell, action, actor string, detail map[string]any) error {
	if detail == nil {
		detail = map[string]any{}
	}
	_, err := tx.Exec(ctx, `INSERT INTO directory_events (cell_id, action, actor, detail) VALUES ($1,$2,$3,$4)`, cell, action, actor, detail)
	return err
}

// Events lists a cell's administrative history, newest first.
func Events(ctx context.Context, tx pgx.Tx, cell string) ([]map[string]any, error) {
	rows, err := tx.Query(ctx, `SELECT action, actor, detail, at FROM directory_events WHERE cell_id=$1 ORDER BY id DESC LIMIT 100`, cell)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var a, who string
		var d map[string]any
		var at time.Time
		if err := rows.Scan(&a, &who, &d, &at); err != nil {
			return nil, err
		}
		out = append(out, map[string]any{"action": a, "actor": who, "detail": d, "at": at})
	}
	return out, rows.Err()
}
