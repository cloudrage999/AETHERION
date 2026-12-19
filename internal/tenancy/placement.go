package tenancy

// Tenant placement registry and tenant moves between cells (CAP-TEN-016). A cell is a unit
// of isolation with a region, residency tags, a capacity and a status; every organization is
// placed in exactly one cell and its placement history is kept. A move is planned first
// (rows per table, residency, capacity and in-flight work as blockers) and executed only
// between cells that share this database, where it re-labels every tenant row in one
// transaction; append-only ledgers keep the cell each entry was written in. Moves between
// databases are reported as not supported here.

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
)

var (
	cellIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,40}$`)
	tagRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9:._-]{0,40}$`)
	statuses = []string{"active", "draining", "closed"}
)

// Cell is one registered cell.
type Cell struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Region     string    `json:"region"`
	Residency  []string  `json:"residency"`
	Capacity   int       `json:"capacity"` // max organizations; 0 = unlimited
	Status     string    `json:"status"`
	Database   string    `json:"database"` // "local" when the cell shares this database
	Tenants    int       `json:"tenants"`
	CreatedAt  time.Time `json:"created_at"`
	Accepting  bool      `json:"accepting"`
	Local      bool      `json:"local"`
	LocalCell  bool      `json:"this_cell"`
	FreeSlots  *int      `json:"free_slots"`
	UpdatedAt  time.Time `json:"updated_at"`
	Placements []string  `json:"-"`
}

// CellInput registers or updates a cell.
type CellInput struct {
	Name      string   `json:"name"`
	Region    string   `json:"region"`
	Residency []string `json:"residency"`
	Capacity  int      `json:"capacity"`
	Status    string   `json:"status"`
	Database  string   `json:"database"`
}

const cellCols = `c.id, c.name, c.region, c.residency, c.capacity, c.status, c.database, (SELECT count(*) FROM cell_placements p WHERE p.cell_id=c.id), c.created_at, c.updated_at`

func scanCell(r pgx.Row, local string) (*Cell, error) {
	var c Cell
	if err := r.Scan(&c.ID, &c.Name, &c.Region, &c.Residency, &c.Capacity, &c.Status, &c.Database, &c.Tenants, &c.CreatedAt, &c.UpdatedAt); err != nil {
		return nil, err
	}
	c.Local = c.Database == "local"
	c.LocalCell = c.ID == local
	c.Accepting = c.Status == "active" && (c.Capacity == 0 || c.Tenants < c.Capacity)
	if c.Capacity > 0 {
		f := max(c.Capacity-c.Tenants, 0)
		c.FreeSlots = &f
	}
	return &c, nil
}

// Cells lists the registry; local is this control plane's own cell.
func Cells(ctx context.Context, tx pgx.Tx, local string) ([]Cell, error) {
	rows, err := tx.Query(ctx, `SELECT `+cellCols+` FROM cells c ORDER BY c.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Cell{}
	for rows.Next() {
		c, err := scanCell(rows, local)
		if err != nil {
			return nil, err
		}
		out = append(out, *c)
	}
	return out, rows.Err()
}

// GetCell reads one cell.
func GetCell(ctx context.Context, tx pgx.Tx, id, local string) (*Cell, error) {
	c, err := scanCell(tx.QueryRow(ctx, `SELECT `+cellCols+` FROM cells c WHERE c.id=$1`, id), local)
	if err == pgx.ErrNoRows {
		return nil, &Error{404, "cell not found"}
	}
	return c, err
}

// PutCell registers a cell or updates one.
func PutCell(ctx context.Context, tx pgx.Tx, id string, in CellInput) error {
	if !cellIDRe.MatchString(id) {
		return bad("cell id must be lowercase letters, digits and dashes")
	}
	if in.Name == "" {
		in.Name = id
	}
	if in.Region == "" || len(in.Region) > 60 || len(in.Name) > 120 {
		return bad("region is required (at most 60 characters)")
	}
	if in.Status == "" {
		in.Status = "active"
	}
	if !slices.Contains(statuses, in.Status) {
		return bad("status must be active, draining or closed")
	}
	if in.Capacity < 0 || in.Capacity > 1000000 {
		return bad("capacity is 0 (unlimited) or more")
	}
	if in.Database == "" {
		in.Database = "local"
	}
	if in.Database != "local" && !cellIDRe.MatchString(in.Database) {
		return bad("database is \"local\" (shares this database) or a short name of the cell's own database")
	}
	if in.Residency == nil {
		in.Residency = []string{}
	}
	for _, t := range in.Residency {
		if !tagRe.MatchString(t) {
			return bad("residency tags are short lowercase words such as eu or country:de")
		}
	}
	_, err := tx.Exec(ctx, `INSERT INTO cells (id,name,region,residency,capacity,status,database) VALUES ($1,$2,$3,$4,$5,$6,$7)
		ON CONFLICT (id) DO UPDATE SET name=EXCLUDED.name, region=EXCLUDED.region, residency=EXCLUDED.residency, capacity=EXCLUDED.capacity,
		  status=EXCLUDED.status, database=EXCLUDED.database, updated_at=now()`, id, in.Name, in.Region, in.Residency, in.Capacity, in.Status, in.Database)
	return err
}

// Placement is an organization's cell with its history and residency requirement.
type Placement struct {
	OrgID     string        `json:"org_id"`
	Slug      string        `json:"org"`
	CellID    string        `json:"cell_id"`
	PlacedAt  time.Time     `json:"placed_at"`
	Residency []string      `json:"residency_required"`
	History   []PlacedEvent `json:"history"`
}

// PlacedEvent is one placement change.
type PlacedEvent struct {
	FromCell *string   `json:"from_cell"`
	ToCell   string    `json:"to_cell"`
	Actor    string    `json:"actor"`
	Reason   string    `json:"reason"`
	Rows     *int64    `json:"rows,omitempty"`
	At       time.Time `json:"at"`
}

// GetPlacement reads an organization's placement by slug.
func GetPlacement(ctx context.Context, tx pgx.Tx, slug string) (*Placement, error) {
	var p Placement
	err := tx.QueryRow(ctx, `SELECT o.id::text, o.slug, p.cell_id, p.placed_at, o.residency_required FROM organizations o JOIN cell_placements p ON p.tenant_id=o.id WHERE o.slug=$1`, slug).
		Scan(&p.OrgID, &p.Slug, &p.CellID, &p.PlacedAt, &p.Residency)
	if err == pgx.ErrNoRows {
		return nil, &Error{404, "organization not found"}
	}
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT from_cell, to_cell, actor, reason, rows_moved, at FROM cell_placement_history WHERE tenant_id=$1 ORDER BY at`, p.OrgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	p.History = []PlacedEvent{}
	for rows.Next() {
		var e PlacedEvent
		if err := rows.Scan(&e.FromCell, &e.ToCell, &e.Actor, &e.Reason, &e.Rows, &e.At); err != nil {
			return nil, err
		}
		p.History = append(p.History, e)
	}
	return &p, rows.Err()
}

// SetResidency records the residency tags an organization's cell must carry.
func SetResidency(ctx context.Context, tx pgx.Tx, slug string, tags []string) error {
	for _, t := range tags {
		if !tagRe.MatchString(t) {
			return bad("residency tags are short lowercase words such as eu or country:de")
		}
	}
	if tags == nil {
		tags = []string{}
	}
	tag, err := tx.Exec(ctx, `UPDATE organizations SET residency_required=$2 WHERE slug=$1`, slug, tags)
	if err == nil && tag.RowsAffected() == 0 {
		return &Error{404, "organization not found"}
	}
	return err
}

// MovePlan says whether an organization can move to a cell, and what would move.
type MovePlan struct {
	Org        string           `json:"org"`
	FromCell   string           `json:"from_cell"`
	ToCell     string           `json:"to_cell"`
	Tables     map[string]int64 `json:"tables"`
	TotalRows  int64            `json:"total_rows"`
	Blockers   []string         `json:"blockers"`
	Warnings   []string         `json:"warnings"`
	Executable bool             `json:"executable"`
	Method     string           `json:"method"`
}

// ledgers are append-only, hash-chained records: their cell_id stays the cell where each
// entry was written, which is the historical truth, and they are never rewritten by a move.
var ledgers = []string{"audit_log", "change_events"}

// tenantTables lists the tables that carry both tenant_id and cell_id.
func tenantTables(ctx context.Context, tx pgx.Tx) ([]string, error) {
	rows, err := tx.Query(ctx, `SELECT c.table_name FROM information_schema.columns c
		JOIN information_schema.columns t ON t.table_schema=c.table_schema AND t.table_name=c.table_name AND t.column_name='tenant_id'
		JOIN information_schema.tables tb ON tb.table_schema=c.table_schema AND tb.table_name=c.table_name AND tb.table_type='BASE TABLE'
		WHERE c.table_schema=current_schema() AND c.column_name='cell_id' ORDER BY 1`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// PlanMove computes a move without changing anything.
func PlanMove(ctx context.Context, tx pgx.Tx, slug, to, local string) (*MovePlan, error) {
	p, err := GetPlacement(ctx, tx, slug)
	if err != nil {
		return nil, err
	}
	dst, err := GetCell(ctx, tx, to, local)
	if err != nil {
		return nil, err
	}
	src, err := GetCell(ctx, tx, p.CellID, local)
	if err != nil {
		return nil, err
	}
	mp := &MovePlan{Org: slug, FromCell: p.CellID, ToCell: to, Tables: map[string]int64{}, Blockers: []string{}, Method: "relabel",
		Warnings: []string{"audit and change-event ledgers keep the cell each entry was written in; they are append-only and are not rewritten"}}
	if p.CellID == to {
		mp.Blockers = append(mp.Blockers, "the organization is already in "+to)
	}
	if !dst.Accepting {
		mp.Blockers = append(mp.Blockers, fmt.Sprintf("cell %s is not accepting organizations (status %s, %d of %d placed)", to, dst.Status, dst.Tenants, dst.Capacity))
	}
	for _, r := range p.Residency {
		if !slices.Contains(dst.Residency, r) {
			mp.Blockers = append(mp.Blockers, "cell "+to+" does not satisfy the organization's residency requirement "+r)
		}
	}
	if !src.Local || !dst.Local {
		mp.Method = "unsupported"
		mp.Blockers = append(mp.Blockers, "moving between databases is not supported: both cells must share this database (database \"local\")")
	}
	var inflight int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM jobs WHERE tenant_id=$1 AND status IN ('queued','leased')`, p.OrgID).Scan(&inflight); err != nil {
		return nil, err
	}
	if inflight > 0 {
		mp.Blockers = append(mp.Blockers, fmt.Sprintf("%d jobs are queued or running; wait for them or cancel them", inflight))
	}
	tables, err := tenantTables(ctx, tx)
	if err != nil {
		return nil, err
	}
	for _, t := range tables {
		if slices.Contains(ledgers, t) {
			continue
		}
		var n int64
		if err := tx.QueryRow(ctx, fmt.Sprintf(`SELECT count(*) FROM %s WHERE tenant_id=$1`, pgx.Identifier{t}.Sanitize()), p.OrgID).Scan(&n); err != nil {
			return nil, err
		}
		if n > 0 {
			mp.Tables[t] = n
			mp.TotalRows += n
		}
	}
	if src.Region != dst.Region {
		mp.Warnings = append(mp.Warnings, "the cells are in different regions ("+src.Region+" to "+dst.Region+"); data stays in this database, so check that the database's location satisfies the target region")
	}
	mp.Executable = len(mp.Blockers) == 0
	return mp, nil
}

// Move executes a planned move between cells that share this database: every tenant row is
// re-labelled with the new cell in one transaction, and the placement and its history updated.
func Move(ctx context.Context, tx pgx.Tx, slug, to, local, actor, reason string) (*MovePlan, error) {
	if len(reason) < 3 || len(reason) > 500 {
		return nil, bad("a reason is required (3-500 characters)")
	}
	mp, err := PlanMove(ctx, tx, slug, to, local)
	if err != nil {
		return nil, err
	}
	if !mp.Executable {
		sort.Strings(mp.Blockers)
		return mp, &Error{409, "the move is blocked: " + fmt.Sprint(mp.Blockers)}
	}
	var orgID string
	if err := tx.QueryRow(ctx, `SELECT id::text FROM organizations WHERE slug=$1 FOR UPDATE`, slug).Scan(&orgID); err != nil {
		return nil, err
	}
	var moved int64
	for t := range mp.Tables {
		tag, err := tx.Exec(ctx, fmt.Sprintf(`UPDATE %s SET cell_id=$2 WHERE tenant_id=$1`, pgx.Identifier{t}.Sanitize()), orgID, to)
		if err != nil {
			return nil, fmt.Errorf("relabel %s: %w", t, err)
		}
		moved += tag.RowsAffected()
	}
	if _, err := tx.Exec(ctx, `UPDATE organizations SET cell_id=$2 WHERE id=$1`, orgID, to); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE cell_placements SET cell_id=$2, placed_at=now() WHERE tenant_id=$1`, orgID, to); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO cell_placement_history (tenant_id, from_cell, to_cell, actor, reason, rows_moved) VALUES ($1,$2,$3,$4,$5,$6)`,
		orgID, mp.FromCell, to, actor, reason, moved); err != nil {
		return nil, err
	}
	mp.TotalRows = moved
	return mp, nil
}
