// Package tenancy manages organizations (tenants), memberships, cell placement and projects.
package tenancy

import (
	"context"
	"errors"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
)

// Org is an organization (the tenant boundary).
type Org struct {
	ID        string    `json:"id"`
	Slug      string    `json:"slug"`
	Name      string    `json:"name"`
	CellID    string    `json:"cell_id"`
	Role      string    `json:"role,omitempty"` // caller's role, when listed for a user
	CreatedAt time.Time `json:"created_at"`
	// SecondFactorRequired is set when listed for a user.
	SecondFactorRequired bool `json:"require_second_factor,omitempty"`
}

const secondFactorCol = `coalesce((SELECT (st.settings->>'require_second_factor')::boolean FROM org_settings st WHERE st.tenant_id=o.id),false)`

// Member is an organization membership.
type Member struct {
	UserID      string    `json:"user_id"`
	Email       string    `json:"email"`
	DisplayName string    `json:"display_name"`
	Role        string    `json:"role"`
	CreatedAt   time.Time `json:"created_at"`
}

// Project groups products, services and resources.
type Project struct {
	ID          string     `json:"id"`
	Slug        string     `json:"slug"`
	Name        string     `json:"name"`
	Description string     `json:"description"`
	OwnerRef    string     `json:"owner_ref"`
	Kind        string     `json:"kind"`   // project | product
	Access      string     `json:"access"` // open | members
	ArchivedAt  *time.Time `json:"archived_at,omitempty"`
	Members     int        `json:"members"`
	CreatedAt   time.Time  `json:"created_at"`
}

var slugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)

// ValidSlug reports whether s is a valid slug.
func ValidSlug(s string) bool { return slugRe.MatchString(s) }

// EnsureCell registers the local cell.
func EnsureCell(ctx context.Context, tx pgx.Tx, id, region string) error {
	_, err := tx.Exec(ctx, `INSERT INTO cells(id,name,region) VALUES ($1,$1,$2) ON CONFLICT (id) DO NOTHING`, id, region)
	return err
}

// CreateOrg creates an org, its cell placement and an owner membership (system tx).
func CreateOrg(ctx context.Context, tx pgx.Tx, slug, name, cellID, ownerUserID string) (*Org, error) {
	if !ValidSlug(slug) {
		return nil, errors.New("invalid slug: lowercase letters, digits and dashes, 2-63 chars")
	}
	var status string
	var capacity, placed int
	if err := tx.QueryRow(ctx, `SELECT status, capacity, (SELECT count(*) FROM cell_placements WHERE cell_id=$1) FROM cells WHERE id=$1`, cellID).
		Scan(&status, &capacity, &placed); err == nil && (status != "active" || (capacity > 0 && placed >= capacity)) {
		return nil, &Error{409, "cell " + cellID + " is not accepting new organizations"}
	}
	o := &Org{ID: ids.New(), Slug: slug, Name: name, CellID: cellID, Role: "owner"}
	if err := tx.QueryRow(ctx, `INSERT INTO organizations(id,slug,name,cell_id) VALUES ($1,$2,$3,$4) RETURNING created_at`,
		o.ID, slug, name, cellID).Scan(&o.CreatedAt); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO cell_placement_history(tenant_id,from_cell,to_cell,actor,reason) VALUES ($1,NULL,$2,'system','initial placement')`, o.ID, cellID); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO cell_placements(tenant_id,cell_id) VALUES ($1,$2)`, o.ID, cellID); err != nil {
		return nil, err
	}
	_, err := tx.Exec(ctx, `INSERT INTO memberships(tenant_id,cell_id,user_id,role) VALUES ($1,$2,$3,'owner')`, o.ID, cellID, ownerUserID)
	return o, err
}

// OrgsForUser lists orgs the user belongs to with their role (system tx).
func OrgsForUser(ctx context.Context, tx pgx.Tx, userID string) ([]Org, error) {
	rows, err := tx.Query(ctx, `SELECT o.id,o.slug,o.name,o.cell_id,m.role,o.created_at,`+secondFactorCol+` FROM organizations o
		JOIN memberships m ON m.tenant_id=o.id WHERE m.user_id=$1 ORDER BY o.name`, userID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Org, error) {
		var o Org
		err := r.Scan(&o.ID, &o.Slug, &o.Name, &o.CellID, &o.Role, &o.CreatedAt, &o.SecondFactorRequired)
		return o, err
	})
}

// ResolveMembership finds an org by ID or slug and the user's role in it (system tx).
// Returns db.ErrNotFound when the org does not exist OR the user is not a member, so the
// API never reveals the existence of other tenants.
func ResolveMembership(ctx context.Context, tx pgx.Tx, orgRef, userID string) (*Org, error) {
	o := &Org{}
	q := `SELECT o.id,o.slug,o.name,o.cell_id,m.role,o.created_at,` + secondFactorCol + ` FROM organizations o
		JOIN memberships m ON m.tenant_id=o.id AND m.user_id=$2 WHERE `
	if ids.Valid(orgRef) {
		q += `o.id=$1::uuid`
	} else {
		q += `o.slug=$1`
	}
	err := tx.QueryRow(ctx, q, orgRef, userID).Scan(&o.ID, &o.Slug, &o.Name, &o.CellID, &o.Role, &o.CreatedAt, &o.SecondFactorRequired)
	return o, db.NotFound(err)
}

// ListMembers lists org members (tenant tx; users table is global and joined by id).
func ListMembers(ctx context.Context, tx pgx.Tx, tenantID string) ([]Member, error) {
	rows, err := tx.Query(ctx, `SELECT u.id,u.email,u.display_name,m.role,m.created_at FROM memberships m
		JOIN users u ON u.id=m.user_id WHERE m.tenant_id=$1 ORDER BY u.email`, tenantID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Member, error) {
		var m Member
		err := r.Scan(&m.UserID, &m.Email, &m.DisplayName, &m.Role, &m.CreatedAt)
		return m, err
	})
}

// UpsertMember adds or changes a member's role.
func UpsertMember(ctx context.Context, tx pgx.Tx, tenantID, cellID, userID, role string) error {
	_, err := tx.Exec(ctx, `INSERT INTO memberships(tenant_id,cell_id,user_id,role) VALUES ($1,$2,$3,$4)
		ON CONFLICT (tenant_id,user_id) DO UPDATE SET role=EXCLUDED.role`, tenantID, cellID, userID, role)
	return err
}

// CountOwners counts owners in a tenant (to prevent removing the last owner).
func CountOwners(ctx context.Context, tx pgx.Tx, tenantID string) (int, error) {
	var n int
	err := tx.QueryRow(ctx, `SELECT count(*) FROM memberships WHERE tenant_id=$1 AND role='owner'`, tenantID).Scan(&n)
	return n, err
}

// CreateProject inserts a project.
func CreateProject(ctx context.Context, tx pgx.Tx, tenantID, cellID, slug, name, desc, owner string) (*Project, error) {
	if !ValidSlug(slug) {
		return nil, errors.New("invalid slug")
	}
	p := &Project{ID: ids.New(), Slug: slug, Name: name, Description: desc, OwnerRef: owner, Kind: "project", Access: "open"}
	err := tx.QueryRow(ctx, `INSERT INTO projects(id,tenant_id,cell_id,slug,name,description,owner_ref) VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING created_at`,
		p.ID, tenantID, cellID, slug, name, desc, owner).Scan(&p.CreatedAt)
	return p, err
}

// ListProjects lists projects in the tenant.
func ListProjects(ctx context.Context, tx pgx.Tx) ([]Project, error) {
	rows, err := tx.Query(ctx, `SELECT `+projectCols+` FROM projects p ORDER BY archived_at NULLS FIRST, name`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Project, error) { return scanProject(r) })
}
