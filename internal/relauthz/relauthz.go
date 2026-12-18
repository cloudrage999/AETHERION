// Package relauthz adds optional relationship-based authorization backed by OpenFGA
// (CAP-SEC-005). Roles stay the primary model. An organization turns this on only when roles are
// too coarse, for example to let a viewer operate one environment, or to limit developers to the
// environments and projects they were granted.
//
// AETHERION owns one OpenFGA store per organization and writes its own authorization model to it.
// Grants are written to OpenFGA and mirrored locally for listing and audit; every decision is an
// OpenFGA check against the pinned model. When OpenFGA cannot answer, a grant never applies, and
// in restrict mode the operation is refused (fail closed).
package relauthz

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/secrets"
	"github.com/aetherion/aetherion/pkg/provider/restclient"
)

// Error is a typed failure with an HTTP status.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func bad(f string, a ...any) error { return &Error{400, fmt.Sprintf(f, a...)} }

// Modes.
const (
	// ModeGrant: roles decide as before; a relationship can additionally grant an operation
	// that the member's role does not include.
	ModeGrant = "grant"
	// ModeRestrict: members below admin also need the relationship, even when their role
	// allows the operation. Admins and owners are never restricted, so an outage cannot lock
	// the organization out.
	ModeRestrict = "restrict"
)

// Settings is an organization's OpenFGA configuration. The API token is only a reference.
type Settings struct {
	URL       string     `json:"url"`
	AllowHTTP bool       `json:"allow_http"`
	TokenRef  string     `json:"token_ref"`
	Mode      string     `json:"mode"`
	Enabled   *bool      `json:"enabled"`
	StoreID   string     `json:"store_id,omitempty"`
	ModelID   string     `json:"model_id,omitempty"`
	UpdatedBy string     `json:"updated_by,omitempty"`
	UpdatedAt *time.Time `json:"updated_at,omitempty"`
}

// Grant is one relationship tuple written by AETHERION.
type Grant struct {
	ID        string    `json:"id"`
	Subject   string    `json:"subject"`
	Relation  string    `json:"relation"`
	Object    string    `json:"object"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
}

// Decision is the outcome of combining a role decision with a relationship check.
type Decision struct {
	Allowed bool
	// Via is "role", "relationship" or "" (denied).
	Via    string
	Reason string
	// Unavailable is set when OpenFGA could not answer and that mattered.
	Unavailable bool
}

// Service is the relationship-authorization service.
type Service struct {
	DB      *db.DB
	Secrets *secrets.Service
}

// Model is AETHERION's authorization model (OpenFGA schema 1.1).
//
//	team:        member
//	project:     owner, editor (or owner), viewer (or editor)
//	environment: project (parent), operator (or editor of the project),
//	             viewer (or operator, or viewer of the project)
var Model = json.RawMessage(`{"schema_version":"1.1","type_definitions":[
 {"type":"user"},
 {"type":"team","relations":{"member":{"this":{}}},
  "metadata":{"relations":{"member":{"directly_related_user_types":[{"type":"user"}]}}}},
 {"type":"project","relations":{
   "owner":{"this":{}},
   "editor":{"union":{"child":[{"this":{}},{"computedUserset":{"relation":"owner"}}]}},
   "viewer":{"union":{"child":[{"this":{}},{"computedUserset":{"relation":"editor"}}]}}},
  "metadata":{"relations":{
   "owner":{"directly_related_user_types":[{"type":"user"},{"type":"team","relation":"member"}]},
   "editor":{"directly_related_user_types":[{"type":"user"},{"type":"team","relation":"member"}]},
   "viewer":{"directly_related_user_types":[{"type":"user"},{"type":"team","relation":"member"}]}}}},
 {"type":"environment","relations":{
   "project":{"this":{}},
   "operator":{"union":{"child":[{"this":{}},{"tupleToUserset":{"tupleset":{"relation":"project"},"computedUserset":{"relation":"editor"}}}]}},
   "viewer":{"union":{"child":[{"this":{}},{"computedUserset":{"relation":"operator"}},{"tupleToUserset":{"tupleset":{"relation":"project"},"computedUserset":{"relation":"viewer"}}}]}}},
  "metadata":{"relations":{
   "project":{"directly_related_user_types":[{"type":"project"}]},
   "operator":{"directly_related_user_types":[{"type":"user"},{"type":"team","relation":"member"}]},
   "viewer":{"directly_related_user_types":[{"type":"user"},{"type":"team","relation":"member"}]}}}}
]}`)

// relations grantable per object type (environment#project is derived, never granted).
var relations = map[string][]string{
	"team":        {"member"},
	"project":     {"owner", "editor", "viewer"},
	"environment": {"operator", "viewer"},
}

var (
	uuidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	teamRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
)

func (s *Service) client(ctx context.Context, tenantID string, st *Settings) (*restclient.Client, error) {
	c, err := restclient.New(st.URL, st.AllowHTTP)
	if err != nil {
		return nil, bad("url: %v", err)
	}
	tok, err := s.Secrets.Resolve(ctx, tenantID, st.TokenRef)
	if err != nil {
		return nil, &Error{502, "OpenFGA token could not be resolved"}
	}
	c.Bearer = tok
	c.HTTP.Timeout = 5 * time.Second
	return c, nil
}

// Put validates the settings, creates the organization's store on first use and writes the
// authorization model. Changing the URL creates a new store; grants are not copied over.
func (s *Service) Put(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in Settings) (*Settings, error) {
	if in.Mode == "" {
		in.Mode = ModeGrant
	}
	if in.Mode != ModeGrant && in.Mode != ModeRestrict {
		return nil, bad("mode must be grant or restrict")
	}
	if in.TokenRef == "" || !secrets.ValidRef(in.TokenRef) {
		return nil, bad("token_ref must be a secret reference")
	}
	enabled := in.Enabled == nil || *in.Enabled
	in.Enabled = &enabled
	c, err := s.client(ctx, tenantID, &in)
	if err != nil {
		return nil, err
	}
	prev, err := s.Get(ctx, tx, tenantID)
	if err != nil {
		return nil, err
	}
	storeID := ""
	if prev != nil && prev.URL == in.URL {
		storeID = prev.StoreID
	}
	if storeID == "" {
		var out struct {
			ID string `json:"id"`
		}
		if _, err := c.Do(ctx, "POST", "/stores", map[string]any{"name": "aetherion-" + tenantID}, &out); err != nil || out.ID == "" {
			return nil, &Error{502, fmt.Sprintf("OpenFGA store could not be created: %v", err)}
		}
		storeID = out.ID
	}
	var m struct {
		ID string `json:"authorization_model_id"`
	}
	if _, err := c.Do(ctx, "POST", "/stores/"+storeID+"/authorization-models", Model, &m); err != nil || m.ID == "" {
		return nil, &Error{502, fmt.Sprintf("authorization model was not accepted: %v", err)}
	}
	in.StoreID, in.ModelID = storeID, m.ID
	if _, err := tx.Exec(ctx, `
		INSERT INTO relationship_authz (tenant_id, cell_id, url, allow_http, token_ref, mode, store_id, model_id, enabled, updated_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
		ON CONFLICT (tenant_id) DO UPDATE SET url=$3, allow_http=$4, token_ref=$5, mode=$6, store_id=$7, model_id=$8,
		  enabled=$9, updated_by=$10, updated_at=now()`,
		tenantID, cellID, in.URL, in.AllowHTTP, in.TokenRef, in.Mode, storeID, m.ID, enabled, actor); err != nil {
		return nil, err
	}
	if prev != nil && prev.StoreID != storeID {
		if _, err := tx.Exec(ctx, `DELETE FROM relationship_grants WHERE tenant_id=$1`, tenantID); err != nil {
			return nil, err
		}
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "relauthz.configured",
		Target: "relationship-authz", Outcome: "success", Payload: map[string]any{"mode": in.Mode, "store_id": storeID, "model_id": m.ID, "enabled": enabled}}); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, tenantID)
}

// Get returns the settings, or nil when not configured.
func (s *Service) Get(ctx context.Context, tx pgx.Tx, tenantID string) (*Settings, error) {
	var st Settings
	var en bool
	var at time.Time
	err := tx.QueryRow(ctx, `SELECT url, allow_http, token_ref, mode, store_id, model_id, enabled, updated_by, updated_at
		FROM relationship_authz WHERE tenant_id=$1`, tenantID).
		Scan(&st.URL, &st.AllowHTTP, &st.TokenRef, &st.Mode, &st.StoreID, &st.ModelID, &en, &st.UpdatedBy, &at)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	st.Enabled, st.UpdatedAt = &en, &at
	return &st, nil
}

func splitObject(o string) (typ, id string, ok bool) {
	typ, id, ok = strings.Cut(o, ":")
	return
}

// validate checks a grant against the model and the organization: the user must be a member,
// projects and environments must exist in this organization.
func (s *Service) validate(ctx context.Context, tx pgx.Tx, tenantID string, g *Grant) error {
	typ, id, ok := splitObject(g.Object)
	rels, known := relations[typ]
	if !ok || !known {
		return bad("object must be team:<name>, project:<id> or environment:<id>")
	}
	if !contains(rels, g.Relation) {
		return bad("relation for %s must be one of %s", typ, strings.Join(rels, ", "))
	}
	switch typ {
	case "team":
		if !teamRe.MatchString(id) {
			return bad("team names are lowercase letters, digits, - and _")
		}
	case "project", "environment":
		if !uuidRe.MatchString(id) {
			return bad("%s id must be a UUID", typ)
		}
		table := map[string]string{"project": "projects", "environment": "environments"}[typ]
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM `+table+` WHERE id=$1 AND tenant_id=$2`, id, tenantID).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			return &Error{404, typ + " not found"}
		}
	}
	styp, sid, ok := splitObject(g.Subject)
	switch {
	case ok && styp == "user" && uuidRe.MatchString(sid):
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM memberships WHERE tenant_id=$1 AND user_id=$2`, tenantID, sid).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			return &Error{404, "user is not a member of this organization"}
		}
	case ok && styp == "team" && strings.HasSuffix(sid, "#member") && teamRe.MatchString(strings.TrimSuffix(sid, "#member")):
		if typ == "team" {
			return bad("teams cannot be members of teams")
		}
	default:
		return bad("subject must be user:<user id> or team:<name>#member")
	}
	return nil
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

type tupleKey struct {
	User     string `json:"user"`
	Relation string `json:"relation"`
	Object   string `json:"object"`
}

func (s *Service) active(ctx context.Context, tx pgx.Tx, tenantID string) (*Settings, error) {
	st, err := s.Get(ctx, tx, tenantID)
	if err != nil {
		return nil, err
	}
	if st == nil || !*st.Enabled {
		return nil, &Error{409, "relationship authorization is not configured"}
	}
	return st, nil
}

// AddGrant writes the tuple to OpenFGA, then records it. Writing an existing tuple is a no-op.
func (s *Service) AddGrant(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, g Grant) (*Grant, error) {
	st, err := s.active(ctx, tx, tenantID)
	if err != nil {
		return nil, err
	}
	if err := s.validate(ctx, tx, tenantID, &g); err != nil {
		return nil, err
	}
	var existing Grant
	err = tx.QueryRow(ctx, `SELECT id, subject, relation, object, created_by, created_at FROM relationship_grants
		WHERE tenant_id=$1 AND subject=$2 AND relation=$3 AND object=$4`, tenantID, g.Subject, g.Relation, g.Object).
		Scan(&existing.ID, &existing.Subject, &existing.Relation, &existing.Object, &existing.CreatedBy, &existing.CreatedAt)
	if err == nil {
		return &existing, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	c, err := s.client(ctx, tenantID, st)
	if err != nil {
		return nil, err
	}
	body := map[string]any{"authorization_model_id": st.ModelID,
		"writes": map[string]any{"tuple_keys": []tupleKey{{g.Subject, g.Relation, g.Object}}, "on_duplicate": "ignore"}}
	if _, err := c.Do(ctx, "POST", "/stores/"+st.StoreID+"/write", body, nil); err != nil {
		return nil, &Error{502, fmt.Sprintf("OpenFGA refused the grant: %v", err)}
	}
	if err := tx.QueryRow(ctx, `INSERT INTO relationship_grants (tenant_id, cell_id, subject, relation, object, created_by)
		VALUES ($1,$2,$3,$4,$5,$6) RETURNING id, created_at`, tenantID, cellID, g.Subject, g.Relation, g.Object, actor).
		Scan(&g.ID, &g.CreatedAt); err != nil {
		return nil, err
	}
	g.CreatedBy = actor
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "relauthz.granted",
		Target: g.Object, Outcome: "success", Payload: map[string]any{"subject": g.Subject, "relation": g.Relation}}); err != nil {
		return nil, err
	}
	return &g, nil
}

// RemoveGrant deletes the tuple in OpenFGA, then the record.
func (s *Service) RemoveGrant(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string) error {
	st, err := s.active(ctx, tx, tenantID)
	if err != nil {
		return err
	}
	var g Grant
	if err := tx.QueryRow(ctx, `SELECT subject, relation, object FROM relationship_grants WHERE id=$1 AND tenant_id=$2`, id, tenantID).
		Scan(&g.Subject, &g.Relation, &g.Object); errors.Is(err, pgx.ErrNoRows) {
		return &Error{404, "grant not found"}
	} else if err != nil {
		return err
	}
	c, err := s.client(ctx, tenantID, st)
	if err != nil {
		return err
	}
	body := map[string]any{"authorization_model_id": st.ModelID,
		"deletes": map[string]any{"tuple_keys": []tupleKey{{g.Subject, g.Relation, g.Object}}, "on_missing": "ignore"}}
	if _, err := c.Do(ctx, "POST", "/stores/"+st.StoreID+"/write", body, nil); err != nil {
		return &Error{502, fmt.Sprintf("OpenFGA refused the removal: %v", err)}
	}
	if _, err := tx.Exec(ctx, `DELETE FROM relationship_grants WHERE id=$1 AND tenant_id=$2`, id, tenantID); err != nil {
		return err
	}
	_, err = audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "relauthz.revoked",
		Target: g.Object, Outcome: "success", Payload: map[string]any{"subject": g.Subject, "relation": g.Relation}})
	return err
}

// Grants lists recorded grants, optionally for one object.
func (s *Service) Grants(ctx context.Context, tx pgx.Tx, tenantID, object string) ([]Grant, error) {
	rows, err := tx.Query(ctx, `SELECT id, subject, relation, object, created_by, created_at FROM relationship_grants
		WHERE tenant_id=$1 AND ($2 = '' OR object=$2) ORDER BY created_at`, tenantID, object)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Grant, error) {
		var g Grant
		err := r.Scan(&g.ID, &g.Subject, &g.Relation, &g.Object, &g.CreatedBy, &g.CreatedAt)
		return g, err
	})
}

// check asks OpenFGA. The environment's project link is passed as a contextual tuple from
// AETHERION's own records, so moving an environment needs no tuple maintenance.
func (s *Service) check(ctx context.Context, tx pgx.Tx, tenantID string, st *Settings, userID, relation, object string) (bool, error) {
	typ, id, _ := splitObject(object)
	body := map[string]any{"authorization_model_id": st.ModelID,
		"tuple_key": tupleKey{"user:" + userID, relation, object}}
	if typ == "environment" {
		var project *string
		if err := tx.QueryRow(ctx, `SELECT project_id::text FROM environments WHERE id=$1 AND tenant_id=$2`, id, tenantID).Scan(&project); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return false, err
		}
		if project != nil {
			body["contextual_tuples"] = map[string]any{"tuple_keys": []tupleKey{{"project:" + *project, "project", object}}}
		}
	}
	c, err := s.client(ctx, tenantID, st)
	if err != nil {
		return false, err
	}
	var out struct {
		Allowed bool `json:"allowed"`
	}
	code, err := c.Do(ctx, "POST", "/stores/"+st.StoreID+"/check", body, &out)
	if err != nil {
		return false, err
	}
	if code != 200 {
		return false, fmt.Errorf("OpenFGA check returned %d", code)
	}
	return out.Allowed, nil
}

// Check is the explain endpoint: whether userID has relation on object, from OpenFGA.
func (s *Service) Check(ctx context.Context, tx pgx.Tx, tenantID, userID, relation, object string) (bool, error) {
	st, err := s.active(ctx, tx, tenantID)
	if err != nil {
		return false, err
	}
	typ, _, _ := splitObject(object)
	if !contains(relations[typ], relation) {
		return false, bad("unknown relation %q for %q", relation, typ)
	}
	ok, err := s.check(ctx, tx, tenantID, st, userID, relation, object)
	if err != nil {
		return false, &Error{503, "OpenFGA did not answer: " + err.Error()}
	}
	return ok, nil
}

// Decide combines the role decision with the relationship on object. admin is true for
// owners and admins, who are never restricted.
func (s *Service) Decide(ctx context.Context, tx pgx.Tx, tenantID, userID string, roleAllowed, admin bool, relation, object string) (Decision, error) {
	role := Decision{Allowed: roleAllowed, Via: "role"}
	if !roleAllowed {
		role = Decision{Reason: "role does not grant this"}
	}
	st, err := s.Get(ctx, tx, tenantID)
	if err != nil || st == nil || !*st.Enabled || userID == "" || admin {
		return role, err
	}
	if roleAllowed && st.Mode == ModeGrant {
		return role, nil
	}
	ok, cerr := s.check(ctx, tx, tenantID, st, userID, relation, object)
	switch {
	case cerr != nil && roleAllowed: // restrict mode: fail closed
		return Decision{Unavailable: true, Reason: "relationship check unavailable; restricted operations are refused until OpenFGA answers"}, nil
	case cerr != nil:
		return Decision{Unavailable: true, Reason: "role does not grant this, and the relationship check is unavailable"}, nil
	case ok:
		return Decision{Allowed: true, Via: "relationship", Reason: relation + " on " + object}, nil
	case roleAllowed:
		return Decision{Reason: "restricted: requires " + relation + " on " + object}, nil
	default:
		return Decision{Reason: "role does not grant this, and there is no " + relation + " relationship on " + object}, nil
	}
}
