package tenancy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/platform/db"
)

const projectCols = `p.id,p.slug,p.name,p.description,p.owner_ref,p.kind,p.access,p.archived_at,
	(SELECT count(*) FROM project_members pm WHERE pm.project_id=p.id),p.created_at`

func scanProject(r pgx.Row) (Project, error) {
	var p Project
	err := r.Scan(&p.ID, &p.Slug, &p.Name, &p.Description, &p.OwnerRef, &p.Kind, &p.Access, &p.ArchivedAt, &p.Members, &p.CreatedAt)
	return p, err
}

// Error is a typed tenancy failure.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func bad(f string, a ...any) error { return &Error{400, fmt.Sprintf(f, a...)} }

// ---- organisation settings (CAP-ADM-001) ----

// Settings are organisation-wide administrative choices. Each one is enforced server-side.
type Settings struct {
	AllowedProviders           []string `json:"allowed_providers"`             // empty: every installed provider
	MaxTokenTTLDays            int      `json:"max_token_ttl_days"`            // cap for API and service-account tokens
	DefaultEnvironmentTTLHours int      `json:"default_environment_ttl_hours"` // when an install names none and the blueprint sets none
	RequireSecondFactor        bool     `json:"require_second_factor"`         // members need a second factor, or this organization's identity provider
	RequireProjectForChanges   bool     `json:"require_project_for_changes"`   // every change request must name a project
}

// DefaultSettings are used until an administrator saves settings.
func DefaultSettings() Settings { return Settings{AllowedProviders: []string{}, MaxTokenTTLDays: 90} }

// GetSettings returns the tenant's settings (defaults when unset).
func GetSettings(ctx context.Context, tx pgx.Tx) (Settings, error) {
	st := DefaultSettings()
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT settings FROM org_settings`).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		return st, err
	}
	if st.AllowedProviders == nil {
		st.AllowedProviders = []string{}
	}
	return st, nil
}

// SecondFactorRequired reports whether an organization asks its members for a second factor.
func SecondFactorRequired(ctx context.Context, tx pgx.Tx, tenantID string) (bool, error) {
	var on bool
	err := tx.QueryRow(ctx, `SELECT coalesce((settings->>'require_second_factor')::boolean,false) FROM org_settings WHERE tenant_id=$1`, tenantID).Scan(&on)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return on, err
}

// SaveSettings validates and stores settings; known lists the installed providers.
func SaveSettings(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, st Settings, known []string) (Settings, error) {
	if st.MaxTokenTTLDays < 1 || st.MaxTokenTTLDays > 365 {
		return st, bad("max_token_ttl_days must be 1-365")
	}
	if st.DefaultEnvironmentTTLHours < 0 || st.DefaultEnvironmentTTLHours > 24*365 {
		return st, bad("default_environment_ttl_hours must be 0-8760")
	}
	if st.AllowedProviders == nil {
		st.AllowedProviders = []string{}
	}
	for _, p := range st.AllowedProviders {
		if !slices.Contains(known, p) {
			return st, bad("unknown provider %q", p)
		}
	}
	b, _ := json.Marshal(st)
	_, err := tx.Exec(ctx, `INSERT INTO org_settings(tenant_id,cell_id,settings,updated_by) VALUES ($1,$2,$3,$4)
		ON CONFLICT (tenant_id) DO UPDATE SET settings=EXCLUDED.settings, updated_at=now(), updated_by=EXCLUDED.updated_by`, tenantID, cellID, b, actor)
	return st, err
}

// ProviderAllowed applies the allowed_providers setting.
func (s Settings) ProviderAllowed(p string) bool {
	return len(s.AllowedProviders) == 0 || slices.Contains(s.AllowedProviders, p)
}

// RenameOrg changes the display name.
func RenameOrg(ctx context.Context, tx pgx.Tx, tenantID, name string) error {
	if name == "" || len(name) > 120 {
		return bad("name must be 1-120 characters")
	}
	_, err := tx.Exec(ctx, `UPDATE organizations SET name=$2 WHERE id=$1`, tenantID, name)
	return err
}

// ---- members (CAP-ADM-002) ----

// SetRole changes a member's role, keeping at least one owner.
func SetRole(ctx context.Context, tx pgx.Tx, tenantID, userID, role string) (string, error) {
	var cur string
	if err := tx.QueryRow(ctx, `SELECT role FROM memberships WHERE tenant_id=$1 AND user_id=$2 FOR UPDATE`, tenantID, userID).Scan(&cur); err != nil {
		return "", db.NotFound(err)
	}
	if cur == "owner" && role != "owner" {
		if n, _ := CountOwners(ctx, tx, tenantID); n <= 1 {
			return cur, &Error{409, "cannot demote the last owner"}
		}
	}
	_, err := tx.Exec(ctx, `UPDATE memberships SET role=$3 WHERE tenant_id=$1 AND user_id=$2`, tenantID, userID, role)
	return cur, err
}

// RemoveMember removes a membership (never the last owner) and the user's project memberships.
func RemoveMember(ctx context.Context, tx pgx.Tx, tenantID, userID string) (string, error) {
	var cur string
	if err := tx.QueryRow(ctx, `SELECT role FROM memberships WHERE tenant_id=$1 AND user_id=$2 FOR UPDATE`, tenantID, userID).Scan(&cur); err != nil {
		return "", db.NotFound(err)
	}
	if cur == "owner" {
		if n, _ := CountOwners(ctx, tx, tenantID); n <= 1 {
			return cur, &Error{409, "cannot remove the last owner"}
		}
	}
	if _, err := tx.Exec(ctx, `DELETE FROM project_members WHERE tenant_id=$1 AND user_id=$2`, tenantID, userID); err != nil {
		return cur, err
	}
	_, err := tx.Exec(ctx, `DELETE FROM memberships WHERE tenant_id=$1 AND user_id=$2`, tenantID, userID)
	return cur, err
}

// ---- projects and products (CAP-PRJ-001/004) ----

// ProjectPatch updates a project; nil fields are unchanged.
type ProjectPatch struct {
	Name        *string `json:"name,omitempty"`
	Description *string `json:"description,omitempty"`
	OwnerRef    *string `json:"owner_ref,omitempty"`
	Kind        *string `json:"kind,omitempty"`
	Access      *string `json:"access,omitempty"`
	Archived    *bool   `json:"archived,omitempty"`
}

// GetProject returns one project.
func GetProject(ctx context.Context, tx pgx.Tx, id string) (*Project, error) {
	p, err := scanProject(tx.QueryRow(ctx, `SELECT `+projectCols+` FROM projects p WHERE p.id=$1`, id))
	if err != nil {
		return nil, db.NotFound(err)
	}
	return &p, nil
}

// UpdateProject applies a patch.
func UpdateProject(ctx context.Context, tx pgx.Tx, id string, pp ProjectPatch) (*Project, error) {
	p, err := GetProject(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if pp.Name != nil {
		if *pp.Name == "" || len(*pp.Name) > 120 {
			return nil, bad("name must be 1-120 characters")
		}
		p.Name = *pp.Name
	}
	if pp.Description != nil {
		p.Description = *pp.Description
	}
	if pp.OwnerRef != nil {
		if *pp.OwnerRef == "" {
			return nil, bad("a project always has an owner")
		}
		p.OwnerRef = *pp.OwnerRef
	}
	if pp.Kind != nil {
		if *pp.Kind != "project" && *pp.Kind != "product" {
			return nil, bad("kind must be project or product")
		}
		p.Kind = *pp.Kind
	}
	if pp.Access != nil {
		if *pp.Access != "open" && *pp.Access != "members" {
			return nil, bad("access must be open or members")
		}
		p.Access = *pp.Access
	}
	var archived *time.Time = p.ArchivedAt
	if pp.Archived != nil {
		if *pp.Archived && archived == nil {
			now := time.Now()
			archived = &now
		} else if !*pp.Archived {
			archived = nil
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE projects SET name=$2, description=$3, owner_ref=$4, kind=$5, access=$6, archived_at=$7 WHERE id=$1`,
		id, p.Name, p.Description, p.OwnerRef, p.Kind, p.Access, archived); err != nil {
		return nil, err
	}
	return GetProject(ctx, tx, id)
}

// ProjectMember is a person's role in a project.
type ProjectMember struct {
	UserID    string    `json:"user_id"`
	Email     string    `json:"email"`
	Role      string    `json:"role"`
	AddedBy   string    `json:"added_by"`
	CreatedAt time.Time `json:"created_at"`
}

// ProjectRoles are the roles inside a project.
var ProjectRoles = []string{"lead", "contributor", "viewer"}

// SetProjectMember adds or updates a member; the user must belong to the organisation.
func SetProjectMember(ctx context.Context, tx pgx.Tx, tenantID, cellID, projectID, userID, role, by string) error {
	if !slices.Contains(ProjectRoles, role) {
		return bad("role must be lead, contributor or viewer")
	}
	var ok bool
	if err := tx.QueryRow(ctx, `SELECT true FROM memberships WHERE tenant_id=$1 AND user_id=$2`, tenantID, userID).Scan(&ok); err != nil {
		return bad("the user is not a member of the organisation")
	}
	_, err := tx.Exec(ctx, `INSERT INTO project_members(tenant_id,cell_id,project_id,user_id,role,added_by) VALUES ($1,$2,$3,$4,$5,$6)
		ON CONFLICT (project_id,user_id) DO UPDATE SET role=EXCLUDED.role`, tenantID, cellID, projectID, userID, role, by)
	return err
}

// RemoveProjectMember removes a member.
func RemoveProjectMember(ctx context.Context, tx pgx.Tx, projectID, userID string) error {
	tag, err := tx.Exec(ctx, `DELETE FROM project_members WHERE project_id=$1 AND user_id=$2`, projectID, userID)
	if err == nil && tag.RowsAffected() == 0 {
		return db.ErrNotFound
	}
	return err
}

// ProjectMembers lists a project's members (the users table is global: join in a system or
// tenant transaction with users readable).
func ProjectMembers(ctx context.Context, tx pgx.Tx, projectID string) ([]ProjectMember, error) {
	rows, err := tx.Query(ctx, `SELECT pm.user_id, u.email, pm.role, pm.added_by, pm.created_at FROM project_members pm
		JOIN users u ON u.id=pm.user_id WHERE pm.project_id=$1 ORDER BY pm.role, u.email`, projectID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (ProjectMember, error) {
		var m ProjectMember
		err := r.Scan(&m.UserID, &m.Email, &m.Role, &m.AddedBy, &m.CreatedAt)
		return m, err
	})
}

// CanUseProject reports whether userID may create work (changes, environments) in the
// project. Open projects admit every member whose org role allows the action; members-only
// projects also need a lead or contributor membership. Org owners and admins always may.
// Archived projects accept no new work.
func CanUseProject(ctx context.Context, tx pgx.Tx, projectID, userID, orgRole string) error {
	p, err := GetProject(ctx, tx, projectID)
	if err != nil {
		return err
	}
	if p.ArchivedAt != nil {
		return &Error{409, "project " + p.Slug + " is archived"}
	}
	if p.Access == "open" || orgRole == "owner" || orgRole == "admin" {
		return nil
	}
	var role string
	_ = tx.QueryRow(ctx, `SELECT role FROM project_members WHERE project_id=$1 AND user_id=$2`, projectID, userID).Scan(&role)
	if role == "lead" || role == "contributor" {
		return nil
	}
	return &Error{403, "project " + p.Slug + " is members-only and you are not a lead or contributor"}
}
