package migration

// Provider replacement (CAP-MIG-034): move everything that will act on one connection in
// the future to another connection, for example from an old database server to its
// successor, or from Redis to Valkey. Records of the past (changes, backups taken, costs,
// evidence) keep pointing at the old connection.
//
// A replacement is planned (every dependent object is listed with the operations it will
// run, and each operation is checked against the replacement's provider declaration),
// approved by a second person, applied in one transaction (each rewritten reference is
// recorded with its old value) and can be rolled back from that record.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/platform/ids"
)

// Dependent is one object that will act on the replaced connection.
type Dependent struct {
	Table      string   `json:"table"`
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Operations []string `json:"operations,omitempty"`
	Missing    []string `json:"missing,omitempty"` // operations the replacement does not declare
	Note       string   `json:"note,omitempty"`
}

// ReplacementPlan is the assessed plan.
type ReplacementPlan struct {
	FromProvider string      `json:"from_provider"`
	ToProvider   string      `json:"to_provider"`
	Dependents   []Dependent `json:"dependents"`
	Blockers     []string    `json:"blockers"`
	Compatible   bool        `json:"compatible"`
}

// Replacement is a provider replacement.
type Replacement struct {
	ID           string           `json:"id"`
	Name         string           `json:"name"`
	FromID       string           `json:"from_connection_id"`
	ToID         string           `json:"to_connection_id"`
	Status       string           `json:"status"` // planned, approved, applied, rolled_back
	Plan         *ReplacementPlan `json:"plan"`
	Reason       string           `json:"reason"`
	CreatedBy    string           `json:"created_by"`
	ApprovedBy   *string          `json:"approved_by,omitempty"`
	AppliedBy    *string          `json:"applied_by,omitempty"`
	Rewritten    int              `json:"rewritten"`
	CreatedAt    time.Time        `json:"created_at"`
	AppliedAt    *time.Time       `json:"applied_at,omitempty"`
	RolledBackAt *time.Time       `json:"rolled_back_at,omitempty"`
}

// ReplacementInput plans a replacement.
type ReplacementInput struct {
	Name           string `json:"name"`
	FromConnection string `json:"from_connection_id"`
	ToConnection   string `json:"to_connection_id"`
	Reason         string `json:"reason"`
}

// PlanReplacement lists the dependents and checks them against the replacement provider.
func (s *Service) planReplacement(ctx context.Context, tx pgx.Tx, from, to string) (*ReplacementPlan, error) {
	fc, err := s.Discovery.Get(ctx, tx, from)
	if err != nil {
		return nil, err
	}
	tc, err := s.Discovery.Get(ctx, tx, to)
	if err != nil {
		return nil, err
	}
	if tc.Status == "retired" {
		return nil, bad("the replacement connection is retired")
	}
	caps, ok := s.Registry.Describe(tc.Provider)
	if !ok {
		return nil, bad("provider %s is not installed", tc.Provider)
	}
	p := &ReplacementPlan{FromProvider: fc.Provider, ToProvider: tc.Provider, Dependents: []Dependent{}, Blockers: []string{}}
	check := func(d Dependent) Dependent {
		for _, op := range d.Operations {
			if o, ok := caps.Operation(op); !ok || o.Support == "unsupported" {
				d.Missing = append(d.Missing, op)
			}
		}
		if len(d.Missing) > 0 {
			p.Blockers = append(p.Blockers, fmt.Sprintf("%s %s uses %s, which %s does not declare", d.Table, d.Name, strings.Join(d.Missing, ", "), tc.Provider))
		}
		return d
	}
	// Environment resources still standing: their teardown (and any upgrade) runs on the connection.
	rows, err := tx.Query(ctx, `SELECT r.id::text, e.name||'/'||r.resource_id, r.operation, coalesce(r.teardown_operation,'')
		FROM environment_resources r JOIN environments e ON e.id=r.environment_id
		WHERE r.connection_id=$1 AND e.status NOT IN ('torn_down') ORDER BY 2`, from)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var d Dependent
		var op, td string
		if err := rows.Scan(&d.ID, &d.Name, &op, &td); err != nil {
			rows.Close()
			return nil, err
		}
		d.Table, d.Operations = "environment_resources", []string{op}
		if td != "" && td != op {
			d.Operations = append(d.Operations, td)
		}
		p.Dependents = append(p.Dependents, check(d))
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Environment bindings (upgrades and new resources resolve through them).
	rows, err = tx.Query(ctx, `SELECT id::text, name, bindings FROM environments WHERE status NOT IN ('torn_down') AND bindings::text LIKE '%'||$1||'%' ORDER BY name`, from)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var d Dependent
		var raw []byte
		if err := rows.Scan(&d.ID, &d.Name, &raw); err != nil {
			rows.Close()
			return nil, err
		}
		var b map[string]string
		if json.Unmarshal(raw, &b) == nil {
			var names []string
			for k, v := range b {
				if v == from {
					names = append(names, k)
				}
			}
			slices.Sort(names)
			if len(names) > 0 {
				d.Table, d.Note = "environments", "bindings "+strings.Join(names, ", ")
				p.Dependents = append(p.Dependents, d)
			}
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Self-service actions whose template targets the connection.
	rows, err = tx.Query(ctx, `SELECT id::text, name, coalesce(template->>'operation','') FROM selfservice_actions WHERE template->>'connection_id'=$1 ORDER BY name`, from)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var d Dependent
		var op string
		if err := rows.Scan(&d.ID, &d.Name, &op); err != nil {
			rows.Close()
			return nil, err
		}
		d.Table = "selfservice_actions"
		if op != "" {
			d.Operations = []string{op}
		}
		p.Dependents = append(p.Dependents, check(d))
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Backup policies run the provider's backup support, so the provider must not change.
	rows, err = tx.Query(ctx, `SELECT id::text, name FROM backup_policies WHERE connection_id=$1 AND enabled ORDER BY name`, from)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		d := Dependent{Table: "backup_policies"}
		if err := rows.Scan(&d.ID, &d.Name); err != nil {
			rows.Close()
			return nil, err
		}
		if fc.Provider != tc.Provider {
			d.Note = "backup policies need the same provider"
			p.Blockers = append(p.Blockers, fmt.Sprintf("backup policy %s runs %s backups; %s cannot take them over", d.Name, fc.Provider, tc.Provider))
		}
		p.Dependents = append(p.Dependents, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	p.Compatible = len(p.Blockers) == 0
	return p, nil
}

// CreateReplacement plans and stores a replacement.
func (s *Service) CreateReplacement(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in ReplacementInput) (*Replacement, error) {
	if !nameRe.MatchString(in.Name) {
		return nil, bad("name must match %s", nameRe)
	}
	if !ids.Valid(in.FromConnection) || !ids.Valid(in.ToConnection) || in.FromConnection == in.ToConnection {
		return nil, bad("from_connection_id and to_connection_id must be two different connections")
	}
	if len(in.Reason) < 5 || len(in.Reason) > 1000 {
		return nil, bad("reason must be 5-1000 characters")
	}
	plan, err := s.planReplacement(ctx, tx, in.FromConnection, in.ToConnection)
	if err != nil {
		return nil, err
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO provider_replacements (id,tenant_id,cell_id,name,from_connection_id,to_connection_id,plan,reason,created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`, id, tenantID, cellID, in.Name, in.FromConnection, in.ToConnection, plan, in.Reason, actor); err != nil {
		if strings.Contains(err.Error(), "provider_replacements_name") {
			return nil, conflict("a replacement named %s exists", in.Name)
		}
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "migration.replacement_planned", id, map[string]any{"from": in.FromConnection, "to": in.ToConnection,
		"dependents": len(plan.Dependents), "blockers": len(plan.Blockers)}); err != nil {
		return nil, err
	}
	return s.GetReplacement(ctx, tx, id)
}

const replCols = `id::text,name,from_connection_id::text,to_connection_id::text,status,plan,reason,created_by,approved_by,applied_by,rewritten,created_at,applied_at,rolled_back_at`

func scanRepl(r pgx.Row) (*Replacement, error) {
	var x Replacement
	err := r.Scan(&x.ID, &x.Name, &x.FromID, &x.ToID, &x.Status, &x.Plan, &x.Reason, &x.CreatedBy, &x.ApprovedBy, &x.AppliedBy, &x.Rewritten, &x.CreatedAt, &x.AppliedAt, &x.RolledBackAt)
	return &x, err
}

// GetReplacement reads one replacement.
func (s *Service) GetReplacement(ctx context.Context, tx pgx.Tx, id string) (*Replacement, error) {
	if !ids.Valid(id) {
		return nil, &Error{Code: 404, Msg: "replacement not found"}
	}
	x, err := scanRepl(tx.QueryRow(ctx, `SELECT `+replCols+` FROM provider_replacements WHERE id=$1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, &Error{Code: 404, Msg: "replacement not found"}
	}
	return x, err
}

// ListReplacements lists replacements, newest first.
func (s *Service) ListReplacements(ctx context.Context, tx pgx.Tx, before string) ([]Replacement, error) {
	rows, err := tx.Query(ctx, `SELECT `+replCols+` FROM provider_replacements WHERE ($1='' OR (created_at,id) < (SELECT created_at,id FROM provider_replacements WHERE id=nullif($1,'')::uuid)) ORDER BY created_at DESC, id DESC LIMIT 200`, before)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Replacement, error) { x, err := scanRepl(r); return *x, err })
}

// ApproveReplacement records a second person's approval of a compatible plan. The plan is
// assessed again; if it changed or became incompatible, approval is refused.
func (s *Service) ApproveReplacement(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string) (*Replacement, error) {
	x, err := s.lockReplacement(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if x.Status != "planned" {
		return nil, conflict("replacement is %s", x.Status)
	}
	if x.CreatedBy == actor {
		return nil, forbidden("the person who planned a replacement cannot approve it")
	}
	now, err := s.planReplacement(ctx, tx, x.FromID, x.ToID)
	if err != nil {
		return nil, err
	}
	if !now.Compatible {
		return nil, conflict("the replacement is blocked: %s", strings.Join(now.Blockers, "; "))
	}
	if len(now.Dependents) != len(x.Plan.Dependents) {
		return nil, conflict("dependents changed since the plan (%d then, %d now); plan a new replacement", len(x.Plan.Dependents), len(now.Dependents))
	}
	if _, err := tx.Exec(ctx, `UPDATE provider_replacements SET status='approved', approved_by=$2, approved_at=now() WHERE id=$1`, id, actor); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "migration.replacement_approved", id, nil); err != nil {
		return nil, err
	}
	return s.GetReplacement(ctx, tx, id)
}

func (s *Service) lockReplacement(ctx context.Context, tx pgx.Tx, id string) (*Replacement, error) {
	if !ids.Valid(id) {
		return nil, &Error{Code: 404, Msg: "replacement not found"}
	}
	x, err := scanRepl(tx.QueryRow(ctx, `SELECT `+replCols+` FROM provider_replacements WHERE id=$1 FOR UPDATE`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, &Error{Code: 404, Msg: "replacement not found"}
	}
	return x, err
}

// ApplyReplacement rewrites every dependent reference in one transaction and records each
// old value.
func (s *Service) ApplyReplacement(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string) (*Replacement, error) {
	x, err := s.lockReplacement(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if x.Status != "approved" {
		return nil, conflict("replacement is %s; it needs approval first", x.Status)
	}
	now, err := s.planReplacement(ctx, tx, x.FromID, x.ToID)
	if err != nil {
		return nil, err
	}
	if !now.Compatible {
		return nil, conflict("the replacement is blocked: %s", strings.Join(now.Blockers, "; "))
	}
	n := 0
	record := func(table, rowID string, old any) error {
		raw, _ := json.Marshal(old)
		_, err := tx.Exec(ctx, `INSERT INTO provider_replacement_items (replacement_id,tenant_id,tbl,row_id,old_value) VALUES ($1,$2,$3,$4,$5)`, id, tenantID, table, rowID, raw)
		n++
		return err
	}
	for _, d := range now.Dependents {
		switch d.Table {
		case "environment_resources":
			if _, err := tx.Exec(ctx, `UPDATE environment_resources SET connection_id=$2 WHERE id=$1 AND connection_id=$3`, d.ID, x.ToID, x.FromID); err != nil {
				return nil, err
			}
			err = record(d.Table, d.ID, x.FromID)
		case "environments":
			var raw []byte
			if err := tx.QueryRow(ctx, `SELECT bindings FROM environments WHERE id=$1 FOR UPDATE`, d.ID).Scan(&raw); err != nil {
				return nil, err
			}
			var b map[string]string
			if err := json.Unmarshal(raw, &b); err != nil {
				return nil, err
			}
			for k, v := range b {
				if v == x.FromID {
					b[k] = x.ToID
				}
			}
			if _, err := tx.Exec(ctx, `UPDATE environments SET bindings=$2, updated_at=now() WHERE id=$1`, d.ID, b); err != nil {
				return nil, err
			}
			err = record(d.Table, d.ID, json.RawMessage(raw))
		case "selfservice_actions":
			if _, err := tx.Exec(ctx, `UPDATE selfservice_actions SET template=jsonb_set(template,'{connection_id}',to_jsonb($2::text)), version=version+1, updated_at=now() WHERE id=$1`, d.ID, x.ToID); err != nil {
				return nil, err
			}
			err = record(d.Table, d.ID, x.FromID)
		case "backup_policies":
			if _, err := tx.Exec(ctx, `UPDATE backup_policies SET connection_id=$2 WHERE id=$1`, d.ID, x.ToID); err != nil {
				return nil, err
			}
			err = record(d.Table, d.ID, x.FromID)
		}
		if err != nil {
			return nil, err
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE provider_replacements SET status='applied', applied_by=$2, applied_at=now(), rewritten=$3, plan=$4 WHERE id=$1`, id, actor, n, now); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "migration.replacement_applied", id, map[string]any{"rewritten": n, "from": x.FromID, "to": x.ToID}); err != nil {
		return nil, err
	}
	return s.GetReplacement(ctx, tx, id)
}

// RollbackReplacement restores every recorded reference that still points at the
// replacement; references changed since are left alone and counted.
func (s *Service) RollbackReplacement(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string) (*Replacement, int, error) {
	x, err := s.lockReplacement(ctx, tx, id)
	if err != nil {
		return nil, 0, err
	}
	if x.Status != "applied" {
		return nil, 0, conflict("replacement is %s", x.Status)
	}
	rows, err := tx.Query(ctx, `SELECT tbl, row_id::text, old_value FROM provider_replacement_items WHERE replacement_id=$1`, id)
	if err != nil {
		return nil, 0, err
	}
	type item struct {
		tbl, row string
		old      []byte
	}
	var items []item
	for rows.Next() {
		var it item
		if err := rows.Scan(&it.tbl, &it.row, &it.old); err != nil {
			rows.Close()
			return nil, 0, err
		}
		items = append(items, it)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	skipped := 0
	for _, it := range items {
		var n int64
		switch it.tbl {
		case "environment_resources":
			t, err := tx.Exec(ctx, `UPDATE environment_resources SET connection_id=$2 WHERE id=$1 AND connection_id=$3`, it.row, x.FromID, x.ToID)
			if err != nil {
				return nil, 0, err
			}
			n = t.RowsAffected()
		case "environments":
			t, err := tx.Exec(ctx, `UPDATE environments SET bindings=$2, updated_at=now() WHERE id=$1 AND bindings::text LIKE '%'||$3||'%'`, it.row, it.old, x.ToID)
			if err != nil {
				return nil, 0, err
			}
			n = t.RowsAffected()
		case "selfservice_actions":
			t, err := tx.Exec(ctx, `UPDATE selfservice_actions SET template=jsonb_set(template,'{connection_id}',to_jsonb($2::text)), version=version+1, updated_at=now()
				WHERE id=$1 AND template->>'connection_id'=$3`, it.row, x.FromID, x.ToID)
			if err != nil {
				return nil, 0, err
			}
			n = t.RowsAffected()
		case "backup_policies":
			t, err := tx.Exec(ctx, `UPDATE backup_policies SET connection_id=$2 WHERE id=$1 AND connection_id=$3`, it.row, x.FromID, x.ToID)
			if err != nil {
				return nil, 0, err
			}
			n = t.RowsAffected()
		}
		if n == 0 {
			skipped++
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE provider_replacements SET status='rolled_back', rolled_back_at=now() WHERE id=$1`, id); err != nil {
		return nil, 0, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "migration.replacement_rolled_back", id, map[string]any{"restored": len(items) - skipped, "skipped": skipped}); err != nil {
		return nil, 0, err
	}
	x, err = s.GetReplacement(ctx, tx, id)
	return x, skipped, err
}
