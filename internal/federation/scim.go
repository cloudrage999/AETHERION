package federation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/identity"
	"github.com/aetherion/aetherion/internal/platform/ids"
)

// SCIM 2.0 (RFC 7643/7644) provisioning. Users map to AETHERION users and organization
// memberships; groups map to roles through the organization's group-to-role mapping (the
// same mapping single sign-on uses). Deactivating or deleting a user removes the membership
// and revokes the user's sessions at once.

const (
	SchemaUser   = "urn:ietf:params:scim:schemas:core:2.0:User"
	SchemaGroup  = "urn:ietf:params:scim:schemas:core:2.0:Group"
	SchemaList   = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	SchemaPatch  = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	SchemaError  = "urn:ietf:params:scim:api:messages:2.0:Error"
	ScimPrefix   = "aesc_"
	maxPageCount = 200
)

// ScimError is a SCIM error response.
type ScimError struct {
	Status   int    `json:"-"`
	ScimType string `json:"scimType,omitempty"`
	Detail   string `json:"detail"`
}

func (e *ScimError) Error() string { return e.Detail }

func scimErr(status int, typ, f string, a ...any) error {
	return &ScimError{Status: status, ScimType: typ, Detail: fmt.Sprintf(f, a...)}
}

// ---- tokens ----

// ScimToken is a provisioning credential for one organization.
type ScimToken struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	CreatedBy  string     `json:"created_by"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
}

// CreateScimToken mints a token; the plaintext is returned once.
func (s *Service) CreateScimToken(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, name string) (string, *ScimToken, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 100 {
		return "", nil, bad("name is required")
	}
	tok := ids.Token(ScimPrefix)
	t := &ScimToken{ID: ids.New(), Name: name, CreatedBy: actor}
	if err := tx.QueryRow(ctx, `INSERT INTO scim_tokens (id, tenant_id, cell_id, name, token_hash, created_by) VALUES ($1,$2,$3,$4,$5,$6) RETURNING created_at`,
		t.ID, tenantID, cellID, name, hash(tok), actor).Scan(&t.CreatedAt); err != nil {
		return "", nil, err
	}
	_, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "identity.scim_token_created", Target: "scim_token:" + t.ID, Outcome: "success", Payload: map[string]any{"name": name}})
	return tok, t, err
}

// ScimTokens lists tokens.
func (s *Service) ScimTokens(ctx context.Context, tx pgx.Tx) ([]ScimToken, error) {
	rows, err := tx.Query(ctx, `SELECT id, name, created_by, created_at, last_used_at, revoked_at FROM scim_tokens ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (ScimToken, error) {
		var t ScimToken
		return t, r.Scan(&t.ID, &t.Name, &t.CreatedBy, &t.CreatedAt, &t.LastUsedAt, &t.RevokedAt)
	})
}

// RevokeScimToken revokes a token.
func (s *Service) RevokeScimToken(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string) error {
	if !ids.Valid(id) {
		return &Error{404, "token not found"}
	}
	tag, err := tx.Exec(ctx, `UPDATE scim_tokens SET revoked_at=now() WHERE id=$1 AND revoked_at IS NULL`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return &Error{404, "token not found"}
	}
	_, err = audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "identity.scim_token_revoked", Target: "scim_token:" + id, Outcome: "success"})
	return err
}

// ScimTenant authenticates a SCIM bearer token for an organization slug and returns its
// tenant and cell.
func (s *Service) ScimTenant(ctx context.Context, orgSlug, token string) (string, string, error) {
	if !strings.HasPrefix(token, ScimPrefix) {
		return "", "", scimErr(401, "", "invalid token")
	}
	var tenant, cell string
	err := s.DB.System(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `UPDATE scim_tokens t SET last_used_at=now() FROM organizations o
			WHERE t.token_hash=$1 AND t.revoked_at IS NULL AND o.id=t.tenant_id AND o.slug=$2 RETURNING t.tenant_id::text, t.cell_id`, hash(token), orgSlug).Scan(&tenant, &cell)
	})
	if err != nil {
		return "", "", scimErr(401, "", "invalid token")
	}
	return tenant, cell, nil
}

// ---- users ----

// ScimName is the SCIM name complex attribute.
type ScimName struct {
	GivenName  string `json:"givenName,omitempty"`
	FamilyName string `json:"familyName,omitempty"`
	Formatted  string `json:"formatted,omitempty"`
}

// ScimEmail is one email.
type ScimEmail struct {
	Value   string `json:"value"`
	Type    string `json:"type,omitempty"`
	Primary bool   `json:"primary,omitempty"`
}

// ScimMeta is resource metadata.
type ScimMeta struct {
	ResourceType string    `json:"resourceType"`
	Created      time.Time `json:"created"`
	LastModified time.Time `json:"lastModified"`
	Location     string    `json:"location,omitempty"`
	Version      string    `json:"version"`
}

// ScimRef points at a member or group.
type ScimRef struct {
	Value   string `json:"value"`
	Display string `json:"display,omitempty"`
}

// ScimUser is a SCIM user resource.
type ScimUser struct {
	Schemas     []string    `json:"schemas"`
	ID          string      `json:"id,omitempty"`
	ExternalID  string      `json:"externalId,omitempty"`
	UserName    string      `json:"userName"`
	Name        *ScimName   `json:"name,omitempty"`
	DisplayName string      `json:"displayName,omitempty"`
	Emails      []ScimEmail `json:"emails,omitempty"`
	Active      *bool       `json:"active,omitempty"`
	Groups      []ScimRef   `json:"groups,omitempty"`
	Meta        *ScimMeta   `json:"meta,omitempty"`
	Role        string      `json:"urn:aetherion:params:scim:role,omitempty"`
}

func (u *ScimUser) email() string {
	for _, e := range u.Emails {
		if e.Primary {
			return e.Value
		}
	}
	if len(u.Emails) > 0 {
		return u.Emails[0].Value
	}
	return u.UserName
}

func (u *ScimUser) display() string {
	if u.DisplayName != "" {
		return u.DisplayName
	}
	if u.Name != nil {
		if u.Name.Formatted != "" {
			return u.Name.Formatted
		}
		return strings.TrimSpace(u.Name.GivenName + " " + u.Name.FamilyName)
	}
	return ""
}

func (s *Service) loadUser(ctx context.Context, tx pgx.Tx, id string) (*ScimUser, string, error) {
	if !ids.Valid(id) {
		return nil, "", scimErr(404, "", "user %s not found", id)
	}
	u := &ScimUser{Schemas: []string{SchemaUser}, Name: &ScimName{}, Meta: &ScimMeta{ResourceType: "User"}}
	var active bool
	var version int
	var userID, email, display string
	err := tx.QueryRow(ctx, `SELECT su.id, su.external_id, su.user_name, su.given_name, su.family_name, su.active, su.version, su.created_at, su.updated_at, su.user_id::text, us.email, us.display_name,
		coalesce((SELECT role FROM memberships m WHERE m.tenant_id=su.tenant_id AND m.user_id=su.user_id), '')
		FROM scim_users su JOIN users us ON us.id=su.user_id WHERE su.id=$1`, id).
		Scan(&u.ID, &u.ExternalID, &u.UserName, &u.Name.GivenName, &u.Name.FamilyName, &active, &version, &u.Meta.Created, &u.Meta.LastModified, &userID, &email, &display, &u.Role)
	if err == pgx.ErrNoRows {
		return nil, "", scimErr(404, "", "user %s not found", id)
	}
	if err != nil {
		return nil, "", err
	}
	u.Active, u.DisplayName = &active, display
	u.Emails = []ScimEmail{{Value: email, Type: "work", Primary: true}}
	u.Meta.Version = fmt.Sprintf(`W/"%d"`, version)
	rows, err := tx.Query(ctx, `SELECT id, display_name FROM scim_groups WHERE $1::uuid = ANY(members) ORDER BY display_name`, u.ID)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	for rows.Next() {
		var g ScimRef
		if err := rows.Scan(&g.Value, &g.Display); err != nil {
			return nil, "", err
		}
		u.Groups = append(u.Groups, g)
	}
	return u, userID, rows.Err()
}

// GetScimUser returns one user.
func (s *Service) GetScimUser(ctx context.Context, tx pgx.Tx, id string) (*ScimUser, error) {
	u, _, err := s.loadUser(ctx, tx, id)
	return u, err
}

var filterRe = regexp.MustCompile(`(?i)^\s*(userName|externalId|displayName|emails\.value|emails)\s+eq\s+"([^"]*)"\s*$`)

func parseFilter(f string) (string, string, error) {
	if strings.TrimSpace(f) == "" {
		return "", "", nil
	}
	m := filterRe.FindStringSubmatch(f)
	if m == nil {
		return "", "", scimErr(400, "invalidFilter", "only 'attribute eq \"value\"' filters on userName, externalId, emails.value or displayName are supported")
	}
	return strings.ToLower(m[1]), m[2], nil
}

// ListPage is a SCIM list response.
type ListPage struct {
	Schemas      []string `json:"schemas"`
	TotalResults int      `json:"totalResults"`
	StartIndex   int      `json:"startIndex"`
	ItemsPerPage int      `json:"itemsPerPage"`
	Resources    []any    `json:"Resources"`
}

func paging(start, count int) (int, int) {
	if start < 1 {
		start = 1
	}
	if count < 0 {
		count = 0
	}
	if count == 0 || count > maxPageCount {
		count = maxPageCount
	}
	return start, count
}

// ListScimUsers lists users with an optional equality filter.
func (s *Service) ListScimUsers(ctx context.Context, tx pgx.Tx, filter string, start, count int) (*ListPage, error) {
	attr, val, err := parseFilter(filter)
	if err != nil {
		return nil, err
	}
	start, count = paging(start, count)
	where := "true"
	switch attr {
	case "username":
		where = "lower(su.user_name)=lower($1)"
	case "externalid":
		where = "su.external_id=$1"
	case "emails.value", "emails":
		where = "us.email=lower($1)"
	case "displayname":
		where = "us.display_name=$1"
	}
	args := []any{val}
	if attr == "" {
		where = "$1=$1"
	}
	var total int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM scim_users su JOIN users us ON us.id=su.user_id WHERE `+where, args...).Scan(&total); err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT su.id FROM scim_users su JOIN users us ON us.id=su.user_id WHERE `+where+` ORDER BY su.created_at, su.id OFFSET $2 LIMIT $3`, val, start-1, count)
	if err != nil {
		return nil, err
	}
	idl, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	page := &ListPage{Schemas: []string{SchemaList}, TotalResults: total, StartIndex: start, Resources: []any{}}
	for _, id := range idl {
		u, _, err := s.loadUser(ctx, tx, id)
		if err != nil {
			return nil, err
		}
		page.Resources = append(page.Resources, u)
	}
	page.ItemsPerPage = len(page.Resources)
	return page, nil
}

func (s *Service) mapping(ctx context.Context, tx pgx.Tx) (map[string]string, string) {
	if c, err := s.GetConfig(ctx, tx); err == nil {
		return c.GroupRoles, c.DefaultRole
	}
	return map[string]string{}, "viewer"
}

// syncRole sets a provisioned user's membership from their active state and groups.
func (s *Service) syncRole(ctx context.Context, tx pgx.Tx, tenantID, cellID, scimID string) (string, error) {
	var userID string
	var active bool
	if err := tx.QueryRow(ctx, `SELECT user_id::text, active FROM scim_users WHERE id=$1`, scimID).Scan(&userID, &active); err != nil {
		return "", err
	}
	var cur string
	_ = tx.QueryRow(ctx, `SELECT role FROM memberships WHERE tenant_id=$1 AND user_id=$2`, tenantID, userID).Scan(&cur)
	if cur == "owner" {
		return cur, nil // owners are managed in AETHERION, never by provisioning
	}
	role := ""
	if active {
		rows, err := tx.Query(ctx, `SELECT display_name FROM scim_groups WHERE $1::uuid = ANY(members)`, scimID)
		if err != nil {
			return "", err
		}
		groups, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return "", err
		}
		m, def := s.mapping(ctx, tx)
		role = RoleFor(groups, m, def)
	}
	switch {
	case role == cur:
	case role == "":
		if _, err := tx.Exec(ctx, `DELETE FROM memberships WHERE tenant_id=$1 AND user_id=$2`, tenantID, userID); err != nil {
			return "", err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM project_members WHERE tenant_id=$1 AND user_id=$2`, tenantID, userID); err != nil {
			return "", err
		}
		// The membership is gone, so no session reaches this organization any more. Sessions that
		// may serve another organization are ended only when this one manages the account alone.
		own, err := s.Identity.ManagedBy(ctx, tx, userID, tenantID)
		if err != nil {
			return "", err
		}
		if _, err := tx.Exec(ctx, `UPDATE sessions SET revoked_at=now(), revoked_by='scim', revoke_reason='deprovisioned' WHERE user_id=$1 AND revoked_at IS NULL AND ($2 OR sso_tenant_id=$3)`, userID, own, tenantID); err != nil {
			return "", err
		}
		if _, err := tx.Exec(ctx, `UPDATE api_tokens SET revoked_at=now() WHERE tenant_id=$1 AND user_id=$2 AND revoked_at IS NULL`, tenantID, userID); err != nil {
			return "", err
		}
	default:
		if _, err := tx.Exec(ctx, `INSERT INTO memberships(tenant_id,cell_id,user_id,role) VALUES ($1,$2,$3,$4) ON CONFLICT (tenant_id,user_id) DO UPDATE SET role=EXCLUDED.role`, tenantID, cellID, userID, role); err != nil {
			return "", err
		}
	}
	if role != cur {
		if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: "scim", ActorKind: "system", Action: "identity.scim_role_synced", Target: "user:" + userID, Outcome: "success",
			Payload: map[string]any{"from": cur, "to": role}}); err != nil {
			return "", err
		}
	}
	return role, nil
}

// CreateScimUser provisions a user.
func (s *Service) CreateScimUser(ctx context.Context, tx pgx.Tx, tenantID, cellID string, in ScimUser) (*ScimUser, error) {
	in.UserName = strings.TrimSpace(in.UserName)
	if in.UserName == "" {
		return nil, scimErr(400, "invalidValue", "userName is required")
	}
	email := identity.NormalizeEmail(in.email())
	if !strings.Contains(email, "@") {
		return nil, scimErr(400, "invalidValue", "a work email (or an email userName) is required")
	}
	var exists int
	_ = tx.QueryRow(ctx, `SELECT count(*) FROM scim_users su JOIN users us ON us.id=su.user_id WHERE lower(su.user_name)=lower($1) OR us.email=$2`, in.UserName, email).Scan(&exists)
	if exists > 0 {
		return nil, scimErr(409, "uniqueness", "user %s already exists", in.UserName)
	}
	u, created, err := s.Identity.EnsureFederatedUser(ctx, tx, email, in.display(), true)
	if err != nil && !errors.Is(err, identity.ErrDisabled) {
		return nil, scimErr(400, "invalidValue", "%s", err.Error())
	}
	active := in.Active == nil || *in.Active
	if active && errors.Is(err, identity.ErrDisabled) {
		own, err := s.Identity.ManagedBy(ctx, tx, u.ID, tenantID)
		if err != nil {
			return nil, err
		}
		if !own {
			return nil, scimErr(409, "", "the account of %s is disabled and is not managed by this organization alone; a platform administrator has to enable it", in.UserName)
		}
		if err := s.Identity.EnableUser(ctx, tx, u.ID); err != nil {
			return nil, err
		}
	}
	id := ids.New()
	n := in.Name
	if n == nil {
		n = &ScimName{}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO scim_users (id, tenant_id, cell_id, user_id, external_id, user_name, given_name, family_name, active) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		id, tenantID, cellID, u.ID, in.ExternalID, in.UserName, n.GivenName, n.FamilyName, active); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: "scim", ActorKind: "system", Action: "identity.scim_user_created", Target: "user:" + u.ID, Outcome: "success",
		Payload: map[string]any{"user_name": in.UserName, "external_id": in.ExternalID, "new_account": created, "active": active}}); err != nil {
		return nil, err
	}
	if _, err := s.syncRole(ctx, tx, tenantID, cellID, id); err != nil {
		return nil, err
	}
	return s.GetScimUser(ctx, tx, id)
}

// ReplaceScimUser handles PUT.
func (s *Service) ReplaceScimUser(ctx context.Context, tx pgx.Tx, tenantID, cellID, id string, in ScimUser) (*ScimUser, error) {
	cur, userID, err := s.loadUser(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if in.UserName == "" {
		in.UserName = cur.UserName
	}
	n := in.Name
	if n == nil {
		n = &ScimName{}
	}
	active := in.Active == nil || *in.Active
	return s.applyUser(ctx, tx, tenantID, cellID, id, userID, in.ExternalID, in.UserName, n.GivenName, n.FamilyName, in.display(), active)
}

func (s *Service) applyUser(ctx context.Context, tx pgx.Tx, tenantID, cellID, id, userID, ext, userName, given, family, display string, active bool) (*ScimUser, error) {
	var wasActive bool
	_ = tx.QueryRow(ctx, `SELECT active FROM scim_users WHERE id=$1`, id).Scan(&wasActive)
	if _, err := tx.Exec(ctx, `UPDATE scim_users SET external_id=$2, user_name=$3, given_name=$4, family_name=$5, active=$6, version=version+1, updated_at=now() WHERE id=$1`,
		id, ext, userName, given, family, active); err != nil {
		return nil, err
	}
	if display != "" {
		own, err := s.Identity.ManagedBy(ctx, tx, userID, tenantID)
		if err != nil {
			return nil, err
		}
		if !own {
			display = "" // other organizations see this account too: its name is not ours to change
		}
	}
	if display != "" {
		if _, err := tx.Exec(ctx, `UPDATE users SET display_name=$2 WHERE id=$1`, userID, display); err != nil {
			return nil, err
		}
	}
	if wasActive != active {
		if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: "scim", ActorKind: "system", Action: map[bool]string{true: "identity.scim_user_activated", false: "identity.scim_user_deactivated"}[active],
			Target: "user:" + userID, Outcome: "success"}); err != nil {
			return nil, err
		}
	}
	if _, err := s.syncRole(ctx, tx, tenantID, cellID, id); err != nil {
		return nil, err
	}
	return s.GetScimUser(ctx, tx, id)
}

// PatchOp is one SCIM PATCH operation.
type PatchOp struct {
	Op    string          `json:"op"`
	Path  string          `json:"path"`
	Value json.RawMessage `json:"value"`
}

// PatchRequest is a SCIM PATCH body.
type PatchRequest struct {
	Schemas    []string  `json:"schemas"`
	Operations []PatchOp `json:"Operations"`
}

// scimBool accepts true/false and the strings "True"/"False" some providers send.
func scimBool(raw json.RawMessage) (bool, error) {
	var b bool
	if json.Unmarshal(raw, &b) == nil {
		return b, nil
	}
	var str string
	if json.Unmarshal(raw, &str) == nil {
		return strconv.ParseBool(strings.ToLower(str))
	}
	return false, errors.New("not a boolean")
}

func scimString(raw json.RawMessage) string {
	var str string
	_ = json.Unmarshal(raw, &str)
	return str
}

// PatchScimUser handles PATCH for active, names, userName, externalId and displayName.
func (s *Service) PatchScimUser(ctx context.Context, tx pgx.Tx, tenantID, cellID, id string, req PatchRequest) (*ScimUser, error) {
	cur, userID, err := s.loadUser(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	ext, userName, given, family, display, active := cur.ExternalID, cur.UserName, cur.Name.GivenName, cur.Name.FamilyName, "", *cur.Active
	set := func(path string, v json.RawMessage) error {
		switch strings.ToLower(path) {
		case "active":
			b, err := scimBool(v)
			if err != nil {
				return scimErr(400, "invalidValue", "active must be a boolean")
			}
			active = b
		case "username":
			userName = scimString(v)
		case "externalid":
			ext = scimString(v)
		case "displayname":
			display = scimString(v)
		case "name.givenname":
			given = scimString(v)
		case "name.familyname":
			family = scimString(v)
		case "name":
			var n ScimName
			_ = json.Unmarshal(v, &n)
			given, family = n.GivenName, n.FamilyName
		case "emails", `emails[type eq "work"].value`, "title", "preferredlanguage", "locale", "timezone", "nickname", "name.formatted":
			// accepted and ignored: email changes are not taken from provisioning
		default:
			return scimErr(400, "invalidPath", "attribute %q cannot be patched", path)
		}
		return nil
	}
	for _, op := range req.Operations {
		switch strings.ToLower(op.Op) {
		case "replace", "add":
			if op.Path == "" {
				var obj map[string]json.RawMessage
				if err := json.Unmarshal(op.Value, &obj); err != nil {
					return nil, scimErr(400, "invalidValue", "value must be an object when no path is given")
				}
				for k, v := range obj {
					if err := set(k, v); err != nil {
						return nil, err
					}
				}
				continue
			}
			if err := set(op.Path, op.Value); err != nil {
				return nil, err
			}
		case "remove":
			if strings.EqualFold(op.Path, "externalId") {
				ext = ""
				continue
			}
			return nil, scimErr(400, "mutability", "attribute %q cannot be removed", op.Path)
		default:
			return nil, scimErr(400, "invalidSyntax", "op must be add, replace or remove")
		}
	}
	return s.applyUser(ctx, tx, tenantID, cellID, id, userID, ext, userName, given, family, display, active)
}

// DeleteScimUser deprovisions a user: membership removed, sessions revoked. The account
// itself stays for audit history.
func (s *Service) DeleteScimUser(ctx context.Context, tx pgx.Tx, tenantID, cellID, id string) error {
	_, userID, err := s.loadUser(ctx, tx, id)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE scim_users SET active=false WHERE id=$1`, id); err != nil {
		return err
	}
	if _, err := s.syncRole(ctx, tx, tenantID, cellID, id); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE scim_groups SET members=array_remove(members, $1::uuid), version=version+1, updated_at=now() WHERE $1::uuid = ANY(members)`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM scim_users WHERE id=$1`, id); err != nil {
		return err
	}
	_, err = audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: "scim", ActorKind: "system", Action: "identity.scim_user_deleted", Target: "user:" + userID, Outcome: "success"})
	return err
}

// ---- groups ----

// ScimGroup is a SCIM group resource.
type ScimGroup struct {
	Schemas     []string  `json:"schemas"`
	ID          string    `json:"id,omitempty"`
	ExternalID  string    `json:"externalId,omitempty"`
	DisplayName string    `json:"displayName"`
	Members     []ScimRef `json:"members"`
	Meta        *ScimMeta `json:"meta,omitempty"`
	Role        string    `json:"urn:aetherion:params:scim:role,omitempty"`
}

func (s *Service) loadGroup(ctx context.Context, tx pgx.Tx, id string, withMembers bool) (*ScimGroup, []string, error) {
	if !ids.Valid(id) {
		return nil, nil, scimErr(404, "", "group %s not found", id)
	}
	g := &ScimGroup{Schemas: []string{SchemaGroup}, Meta: &ScimMeta{ResourceType: "Group"}, Members: []ScimRef{}}
	var members []string
	var version int
	err := tx.QueryRow(ctx, `SELECT id, external_id, display_name, members::text[], version, created_at, updated_at FROM scim_groups WHERE id=$1`, id).
		Scan(&g.ID, &g.ExternalID, &g.DisplayName, &members, &version, &g.Meta.Created, &g.Meta.LastModified)
	if err == pgx.ErrNoRows {
		return nil, nil, scimErr(404, "", "group %s not found", id)
	}
	if err != nil {
		return nil, nil, err
	}
	g.Meta.Version = fmt.Sprintf(`W/"%d"`, version)
	m, _ := s.mapping(ctx, tx)
	g.Role = m[g.DisplayName]
	if withMembers && len(members) > 0 {
		rows, err := tx.Query(ctx, `SELECT su.id, us.display_name FROM scim_users su JOIN users us ON us.id=su.user_id WHERE su.id::text = ANY($1) ORDER BY us.display_name`, members)
		if err != nil {
			return nil, nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var r ScimRef
			if err := rows.Scan(&r.Value, &r.Display); err != nil {
				return nil, nil, err
			}
			g.Members = append(g.Members, r)
		}
		if err := rows.Err(); err != nil {
			return nil, nil, err
		}
	}
	return g, members, nil
}

// GetScimGroup returns a group.
func (s *Service) GetScimGroup(ctx context.Context, tx pgx.Tx, id string, withMembers bool) (*ScimGroup, error) {
	g, _, err := s.loadGroup(ctx, tx, id, withMembers)
	return g, err
}

// ListScimGroups lists groups; excludedAttributes=members skips member lists.
func (s *Service) ListScimGroups(ctx context.Context, tx pgx.Tx, filter string, start, count int, withMembers bool) (*ListPage, error) {
	attr, val, err := parseFilter(filter)
	if err != nil {
		return nil, err
	}
	if attr != "" && attr != "displayname" && attr != "externalid" {
		return nil, scimErr(400, "invalidFilter", "groups can be filtered by displayName or externalId")
	}
	start, count = paging(start, count)
	where := "$1=$1"
	if attr == "displayname" {
		where = "display_name=$1"
	} else if attr == "externalid" {
		where = "external_id=$1"
	}
	var total int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM scim_groups WHERE `+where, val).Scan(&total); err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT id FROM scim_groups WHERE `+where+` ORDER BY display_name OFFSET $2 LIMIT $3`, val, start-1, count)
	if err != nil {
		return nil, err
	}
	idl, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	page := &ListPage{Schemas: []string{SchemaList}, TotalResults: total, StartIndex: start, Resources: []any{}}
	for _, id := range idl {
		g, _, err := s.loadGroup(ctx, tx, id, withMembers)
		if err != nil {
			return nil, err
		}
		page.Resources = append(page.Resources, g)
	}
	page.ItemsPerPage = len(page.Resources)
	return page, nil
}

func (s *Service) validMembers(ctx context.Context, tx pgx.Tx, refs []ScimRef) ([]string, error) {
	out := []string{}
	for _, r := range refs {
		if !ids.Valid(r.Value) {
			return nil, scimErr(400, "invalidValue", "member %s is not a provisioned user", r.Value)
		}
		var n int
		_ = tx.QueryRow(ctx, `SELECT count(*) FROM scim_users WHERE id=$1`, r.Value).Scan(&n)
		if n == 0 {
			return nil, scimErr(400, "invalidValue", "member %s is not a provisioned user", r.Value)
		}
		out = append(out, r.Value)
	}
	return out, nil
}

func (s *Service) storeGroup(ctx context.Context, tx pgx.Tx, tenantID, cellID, id, display, ext string, members, before []string) error {
	if _, err := tx.Exec(ctx, `UPDATE scim_groups SET display_name=$2, external_id=$3, members=$4::uuid[], version=version+1, updated_at=now() WHERE id=$1`, id, display, ext, members); err != nil {
		if strings.Contains(err.Error(), "duplicate key") {
			return scimErr(409, "uniqueness", "group %s already exists", display)
		}
		return err
	}
	seen := map[string]bool{}
	for _, m := range append(append([]string{}, members...), before...) {
		if seen[m] {
			continue
		}
		seen[m] = true
		if _, err := s.syncRole(ctx, tx, tenantID, cellID, m); err != nil {
			return err
		}
	}
	return nil
}

// CreateScimGroup creates a group.
func (s *Service) CreateScimGroup(ctx context.Context, tx pgx.Tx, tenantID, cellID string, in ScimGroup) (*ScimGroup, error) {
	in.DisplayName = strings.TrimSpace(in.DisplayName)
	if in.DisplayName == "" {
		return nil, scimErr(400, "invalidValue", "displayName is required")
	}
	members, err := s.validMembers(ctx, tx, in.Members)
	if err != nil {
		return nil, err
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO scim_groups (id, tenant_id, cell_id, display_name, external_id) VALUES ($1,$2,$3,$4,$5) ON CONFLICT (tenant_id, display_name) DO NOTHING`,
		id, tenantID, cellID, in.DisplayName, in.ExternalID); err != nil {
		return nil, err
	}
	var n int
	_ = tx.QueryRow(ctx, `SELECT count(*) FROM scim_groups WHERE id=$1`, id).Scan(&n)
	if n == 0 {
		return nil, scimErr(409, "uniqueness", "group %s already exists", in.DisplayName)
	}
	if err := s.storeGroup(ctx, tx, tenantID, cellID, id, in.DisplayName, in.ExternalID, members, nil); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: "scim", ActorKind: "system", Action: "identity.scim_group_created", Target: "scim_group:" + id, Outcome: "success",
		Payload: map[string]any{"display_name": in.DisplayName, "members": len(members)}}); err != nil {
		return nil, err
	}
	return s.GetScimGroup(ctx, tx, id, true)
}

// ReplaceScimGroup handles PUT.
func (s *Service) ReplaceScimGroup(ctx context.Context, tx pgx.Tx, tenantID, cellID, id string, in ScimGroup) (*ScimGroup, error) {
	cur, before, err := s.loadGroup(ctx, tx, id, false)
	if err != nil {
		return nil, err
	}
	if in.DisplayName == "" {
		in.DisplayName = cur.DisplayName
	}
	members, err := s.validMembers(ctx, tx, in.Members)
	if err != nil {
		return nil, err
	}
	if err := s.storeGroup(ctx, tx, tenantID, cellID, id, in.DisplayName, in.ExternalID, members, before); err != nil {
		return nil, err
	}
	return s.GetScimGroup(ctx, tx, id, true)
}

var memberPathRe = regexp.MustCompile(`(?i)^members\[value eq "([^"]+)"\]$`)

// PatchScimGroup handles member add/remove/replace and displayName changes.
func (s *Service) PatchScimGroup(ctx context.Context, tx pgx.Tx, tenantID, cellID, id string, req PatchRequest) (*ScimGroup, error) {
	cur, before, err := s.loadGroup(ctx, tx, id, false)
	if err != nil {
		return nil, err
	}
	display, ext := cur.DisplayName, cur.ExternalID
	members := append([]string{}, before...)
	has := func(v string) bool {
		for _, m := range members {
			if m == v {
				return true
			}
		}
		return false
	}
	drop := func(v string) {
		out := members[:0]
		for _, m := range members {
			if m != v {
				out = append(out, m)
			}
		}
		members = out
	}
	refs := func(raw json.RawMessage) ([]string, error) {
		var r []ScimRef
		if err := json.Unmarshal(raw, &r); err != nil {
			var one ScimRef
			if err := json.Unmarshal(raw, &one); err != nil {
				return nil, scimErr(400, "invalidValue", "members must be a list of {value}")
			}
			r = []ScimRef{one}
		}
		return s.validMembers(ctx, tx, r)
	}
	for _, op := range req.Operations {
		path := strings.ToLower(op.Path)
		switch strings.ToLower(op.Op) {
		case "add", "replace":
			switch {
			case path == "members":
				l, err := refs(op.Value)
				if err != nil {
					return nil, err
				}
				if strings.EqualFold(op.Op, "replace") {
					members = []string{}
				}
				for _, v := range l {
					if !has(v) {
						members = append(members, v)
					}
				}
			case path == "displayname":
				display = scimString(op.Value)
			case path == "externalid":
				ext = scimString(op.Value)
			case path == "":
				var obj struct {
					DisplayName *string         `json:"displayName"`
					ExternalID  *string         `json:"externalId"`
					Members     json.RawMessage `json:"members"`
				}
				if err := json.Unmarshal(op.Value, &obj); err != nil {
					return nil, scimErr(400, "invalidValue", "value must be an object")
				}
				if obj.DisplayName != nil {
					display = *obj.DisplayName
				}
				if obj.ExternalID != nil {
					ext = *obj.ExternalID
				}
				if len(obj.Members) > 0 {
					l, err := refs(obj.Members)
					if err != nil {
						return nil, err
					}
					for _, v := range l {
						if !has(v) {
							members = append(members, v)
						}
					}
				}
			default:
				return nil, scimErr(400, "invalidPath", "attribute %q cannot be patched", op.Path)
			}
		case "remove":
			if m := memberPathRe.FindStringSubmatch(op.Path); m != nil {
				drop(m[1])
				continue
			}
			if path == "members" {
				if len(op.Value) == 0 {
					members = []string{}
					continue
				}
				var r []ScimRef
				_ = json.Unmarshal(op.Value, &r)
				for _, x := range r {
					drop(x.Value)
				}
				continue
			}
			return nil, scimErr(400, "invalidPath", "attribute %q cannot be removed", op.Path)
		default:
			return nil, scimErr(400, "invalidSyntax", "op must be add, replace or remove")
		}
	}
	if err := s.storeGroup(ctx, tx, tenantID, cellID, id, display, ext, members, before); err != nil {
		return nil, err
	}
	return s.GetScimGroup(ctx, tx, id, true)
}

// DeleteScimGroup deletes a group and re-evaluates its members' roles.
func (s *Service) DeleteScimGroup(ctx context.Context, tx pgx.Tx, tenantID, cellID, id string) error {
	_, before, err := s.loadGroup(ctx, tx, id, false)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM scim_groups WHERE id=$1`, id); err != nil {
		return err
	}
	for _, m := range before {
		if _, err := s.syncRole(ctx, tx, tenantID, cellID, m); err != nil {
			return err
		}
	}
	return nil
}

// ServiceProviderConfig describes what this SCIM service supports.
func ServiceProviderConfig(base string) map[string]any {
	return map[string]any{
		"schemas":               []string{"urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"},
		"documentationUri":      "https://github.com/cloudrage999/AETHERION/blob/main/docs/guides/identity-federation.md",
		"patch":                 map[string]any{"supported": true},
		"bulk":                  map[string]any{"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
		"filter":                map[string]any{"supported": true, "maxResults": maxPageCount},
		"changePassword":        map[string]any{"supported": false},
		"sort":                  map[string]any{"supported": false},
		"etag":                  map[string]any{"supported": false},
		"authenticationSchemes": []map[string]any{{"type": "oauthbearertoken", "name": "Bearer token", "description": "Organization SCIM token (aesc_...)", "primary": true}},
		"meta":                  map[string]any{"resourceType": "ServiceProviderConfig", "location": base + "/ServiceProviderConfig"},
	}
}

// ResourceTypes lists the SCIM resource types.
func ResourceTypes(base string) map[string]any {
	rt := func(name, schema, ep string) map[string]any {
		return map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:ResourceType"}, "id": name, "name": name, "endpoint": ep, "schema": schema,
			"meta": map[string]any{"resourceType": "ResourceType", "location": base + "/ResourceTypes/" + name}}
	}
	l := []any{rt("User", SchemaUser, "/Users"), rt("Group", SchemaGroup, "/Groups")}
	return map[string]any{"schemas": []string{SchemaList}, "totalResults": len(l), "startIndex": 1, "itemsPerPage": len(l), "Resources": l}
}
