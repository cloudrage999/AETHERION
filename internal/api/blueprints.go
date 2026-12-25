package api

import (
	"encoding/json"
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/blueprint"
	"github.com/aetherion/aetherion/internal/environment"
	"github.com/aetherion/aetherion/internal/platform/httpx"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/platform/logx"
	"github.com/aetherion/aetherion/internal/tenancy"
)

// blueprintInput accepts a spec as a JSON object or as YAML/JSON source text.
type blueprintInput struct {
	Spec   json.RawMessage `json:"spec,omitempty"`
	Source string          `json:"source,omitempty"`
}

func (s *Server) listBlueprints(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.BlueprintRead)
	if t == nil {
		return
	}
	status := r.URL.Query().Get("status")
	var out []blueprint.Blueprint
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		out, err = s.Blueprints.List(r.Context(), tx, status)
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, map[string]any{"items": out})
}

func (s *Server) validateBlueprint(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.BlueprintRead)
	if t == nil {
		return
	}
	var in blueprintInput
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	spec, digest, canon, err := s.Blueprints.Prepare(in.Source, in.Spec)
	if verr, ok := err.(*blueprint.ValidationError); ok {
		httpx.JSON(w, 200, map[string]any{"valid": false, "problems": verr.Problems})
		return
	}
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	order, _ := blueprint.Order(spec)
	httpx.JSON(w, 200, map[string]any{"valid": true, "problems": []any{}, "digest": digest, "order": order, "spec": json.RawMessage(canon)})
}

func (s *Server) createBlueprint(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.BlueprintWrite)
	if t == nil {
		return
	}
	var in blueprintInput
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	spec, digest, canon, err := s.Blueprints.Prepare(in.Source, in.Spec)
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	var b *blueprint.Blueprint
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		b, err = s.Blueprints.Create(r.Context(), tx, t.Org.ID, t.Org.CellID, t.P.UserID, t.actor(), spec, digest, canon, logx.RequestID(r.Context()))
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 201, b)
}

func (s *Server) getBlueprint(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.BlueprintRead)
	if t == nil {
		return
	}
	id, ok := s.entityID(w, r)
	if !ok {
		return
	}
	var b *blueprint.Blueprint
	if err := s.tx(r, t, func(tx pgx.Tx) error { var err error; b, err = s.Blueprints.Get(r.Context(), tx, id); return err }); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, b)
}

func (s *Server) updateBlueprint(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.BlueprintWrite)
	if t == nil {
		return
	}
	id, ok := s.entityID(w, r)
	if !ok {
		return
	}
	var in blueprintInput
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	spec, digest, canon, err := s.Blueprints.Prepare(in.Source, in.Spec)
	if err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	var b *blueprint.Blueprint
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		b, err = s.Blueprints.Update(r.Context(), tx, t.Org.ID, t.Org.CellID, id, t.actor(), spec, digest, canon, logx.RequestID(r.Context()))
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, b)
}

func (s *Server) publishBlueprint(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.BlueprintPublish)
	if t == nil {
		return
	}
	id, ok := s.entityID(w, r)
	if !ok {
		return
	}
	var b *blueprint.Blueprint
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		b, err = s.Blueprints.Publish(r.Context(), tx, t.Org.ID, t.Org.CellID, id, t.P.UserID, t.actor(), logx.RequestID(r.Context()))
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, b)
}

func (s *Server) retireBlueprint(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.BlueprintPublish)
	if t == nil {
		return
	}
	id, ok := s.entityID(w, r)
	if !ok {
		return
	}
	var in struct {
		Reason string `json:"reason"`
	}
	if r.ContentLength != 0 {
		if err := httpx.Decode(r, &in); err != nil {
			httpx.Fail(w, r, err)
			return
		}
	}
	if len(in.Reason) > 500 {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "reason too long"))
		return
	}
	var b *blueprint.Blueprint
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		b, err = s.Blueprints.Retire(r.Context(), tx, t.Org.ID, t.Org.CellID, id, t.actor(), in.Reason, logx.RequestID(r.Context()))
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, b)
}

func (s *Server) verifyBlueprint(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.BlueprintRead)
	if t == nil {
		return
	}
	id, ok := s.entityID(w, r)
	if !ok {
		return
	}
	var v *blueprint.Verification
	if err := s.tx(r, t, func(tx pgx.Tx) error { var err error; v, err = s.Blueprints.Verify(r.Context(), tx, id); return err }); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, v)
}

func (s *Server) listSigningKeys(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.BlueprintRead)
	if t == nil {
		return
	}
	var keys []blueprint.SigningKey
	if err := s.tx(r, t, func(tx pgx.Tx) error { var err error; keys, err = s.Blueprints.KeysList(r.Context(), tx); return err }); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	if keys == nil {
		keys = []blueprint.SigningKey{}
	}
	httpx.JSON(w, 200, map[string]any{"items": keys})
}

func (s *Server) listEnvironments(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.EnvironmentRead)
	if t == nil {
		return
	}
	var out []environment.Environment
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		out, err = s.Environments.List(r.Context(), tx, r.URL.Query().Get("status"))
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, map[string]any{"items": out})
}

func (s *Server) createEnvironment(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.EnvironmentWrite)
	if t == nil {
		return
	}
	// Installing an environment creates changes on the caller's behalf.
	if d := authz.Check(authz.Subject{Role: t.Role, Scopes: t.scopes()}, authz.ChangeCreate); !d.Allowed {
		httpx.Fail(w, r, httpx.Errorf(403, "forbidden", "%s", d.Reason))
		return
	}
	var in environment.Request
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	in.DefaultTTLHours = s.settings(r, t).DefaultEnvironmentTTLHours
	var e *environment.Environment
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		if in.ProjectID != "" && ids.Valid(in.ProjectID) {
			if err := tenancy.CanUseProject(r.Context(), tx, in.ProjectID, t.P.UserID, t.Role); err != nil {
				return err
			}
		}
		e, err = s.Environments.Create(r.Context(), tx, t.Org.ID, t.Org.CellID, t.P.UserID, t.actor(), in, logx.RequestID(r.Context()))
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 201, e)
}

func (s *Server) getEnvironment(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.EnvironmentRead)
	if t == nil {
		return
	}
	id, ok := s.entityID(w, r)
	if !ok {
		return
	}
	var e *environment.Environment
	if err := s.tx(r, t, func(tx pgx.Tx) error { var err error; e, err = s.Environments.Get(r.Context(), tx, id); return err }); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, e)
}

func (s *Server) teardownEnvironment(w http.ResponseWriter, r *http.Request) {
	id, ok := s.entityID(w, r)
	if !ok {
		return
	}
	t := s.orgRel(w, r, authz.EnvironmentWrite, "operator", "environment:"+id)
	if t == nil {
		return
	}
	var in struct {
		Reason string `json:"reason"`
	}
	if r.ContentLength != 0 {
		if err := httpx.Decode(r, &in); err != nil {
			httpx.Fail(w, r, err)
			return
		}
	}
	if len(in.Reason) > 500 {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "reason too long"))
		return
	}
	var e *environment.Environment
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		e, err = s.Environments.Teardown(r.Context(), tx, t.Org.ID, t.Org.CellID, id, t.actor(), t.actorKind(), in.Reason, logx.RequestID(r.Context()))
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, e)
}

func (s *Server) extendEnvironment(w http.ResponseWriter, r *http.Request) {
	id, ok := s.entityID(w, r)
	if !ok {
		return
	}
	t := s.orgRel(w, r, authz.EnvironmentWrite, "operator", "environment:"+id)
	if t == nil {
		return
	}
	var in struct {
		TTLHours int `json:"ttl_hours"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if in.TTLHours < 0 || in.TTLHours > 24*365 {
		httpx.Fail(w, r, httpx.Errorf(400, "invalid", "ttl_hours must be between 0 and 8760"))
		return
	}
	var e *environment.Environment
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		e, err = s.Environments.Extend(r.Context(), tx, t.Org.ID, t.Org.CellID, id, t.actor(), in.TTLHours, logx.RequestID(r.Context()))
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, e)
}

func (s *Server) promoteEnvironment(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.EnvironmentWrite)
	if t == nil {
		return
	}
	if d := authz.Check(authz.Subject{Role: t.Role, Scopes: t.scopes()}, authz.ChangeCreate); !d.Allowed {
		httpx.Fail(w, r, httpx.Errorf(403, "forbidden", "%s", d.Reason))
		return
	}
	id, ok := s.entityID(w, r)
	if !ok {
		return
	}
	var in environment.PromoteRequest
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	var e *environment.Environment
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		e, err = s.Environments.Promote(r.Context(), tx, t.Org.ID, t.Org.CellID, t.P.UserID, t.actor(), id, in, logx.RequestID(r.Context()))
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 201, e)
}

func (s *Server) listPromotionRules(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.EnvironmentRead)
	if t == nil {
		return
	}
	var out []environment.Rule
	if err := s.tx(r, t, func(tx pgx.Tx) error { var err error; out, err = s.Environments.Rules(r.Context(), tx); return err }); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	if out == nil {
		out = []environment.Rule{}
	}
	httpx.JSON(w, 200, map[string]any{"items": out})
}

func (s *Server) createPromotionRule(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.OrgAdmin)
	if t == nil {
		return
	}
	var in environment.Rule
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	var out *environment.Rule
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		out, err = s.Environments.CreateRule(r.Context(), tx, t.Org.ID, t.Org.CellID, t.P.UserID, t.actor(), in, logx.RequestID(r.Context()))
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 201, out)
}

func (s *Server) deletePromotionRule(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.OrgAdmin)
	if t == nil {
		return
	}
	id, ok := s.entityID(w, r)
	if !ok {
		return
	}
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		return s.Environments.DeleteRule(r.Context(), tx, t.Org.ID, t.Org.CellID, id, t.actor(), logx.RequestID(r.Context()))
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	w.WriteHeader(204)
}

func (s *Server) listOrphans(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.EnvironmentRead)
	if t == nil {
		return
	}
	var out []environment.Orphan
	if err := s.tx(r, t, func(tx pgx.Tx) error { var err error; out, err = s.Environments.Orphans(r.Context(), tx); return err }); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, map[string]any{"items": out})
}

type upgradeResponse struct {
	Plan        *environment.UpgradePlan `json:"plan"`
	Environment *environment.Environment `json:"environment"`
	DryRun      bool                     `json:"dry_run"`
}

func (s *Server) upgradeEnvironment(w http.ResponseWriter, r *http.Request) {
	s.changeEnvironmentRevision(w, r, false)
}

func (s *Server) rollbackEnvironment(w http.ResponseWriter, r *http.Request) {
	s.changeEnvironmentRevision(w, r, true)
}

// changeEnvironmentRevision serves upgrade and rollback; both run every step through the change pipeline.
func (s *Server) changeEnvironmentRevision(w http.ResponseWriter, r *http.Request, rollback bool) {
	t := s.org(w, r, authz.EnvironmentWrite)
	if t == nil {
		return
	}
	if d := authz.Check(authz.Subject{Role: t.Role, Scopes: t.scopes()}, authz.ChangeCreate); !d.Allowed {
		httpx.Fail(w, r, httpx.Errorf(403, "forbidden", "%s", d.Reason))
		return
	}
	id, ok := s.entityID(w, r)
	if !ok {
		return
	}
	var in environment.UpgradeRequest
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	var out upgradeResponse
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		if rollback {
			out.Plan, out.Environment, err = s.Environments.Rollback(r.Context(), tx, t.Org.ID, t.Org.CellID, t.P.UserID, t.actor(), id, in.Reason, in.DryRun, logx.RequestID(r.Context()))
		} else {
			out.Plan, out.Environment, err = s.Environments.Upgrade(r.Context(), tx, t.Org.ID, t.Org.CellID, t.P.UserID, t.actor(), id, in, logx.RequestID(r.Context()))
		}
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	out.DryRun = in.DryRun
	code := 202
	if in.DryRun {
		code = 200
	}
	httpx.JSON(w, code, out)
}

func (s *Server) environmentRevisions(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.EnvironmentRead)
	if t == nil {
		return
	}
	id, ok := s.entityID(w, r)
	if !ok {
		return
	}
	var out []environment.Revision
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		out, err = s.Environments.Revisions(r.Context(), tx, id)
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	if out == nil {
		out = []environment.Revision{}
	}
	httpx.JSON(w, 200, map[string]any{"items": out})
}

func (s *Server) listQuotas(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.EnvironmentRead)
	if t == nil {
		return
	}
	var out []environment.Quota
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		out, err = s.Environments.Quotas(r.Context(), tx)
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	if out == nil {
		out = []environment.Quota{}
	}
	httpx.JSON(w, 200, map[string]any{"items": out})
}

func (s *Server) createQuota(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.OrgAdmin)
	if t == nil {
		return
	}
	var in environment.Quota
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	var out *environment.Quota
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		out, err = s.Environments.CreateQuota(r.Context(), tx, t.Org.ID, t.Org.CellID, t.P.UserID, t.actor(), in, logx.RequestID(r.Context()))
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 201, out)
}

func (s *Server) deleteQuota(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.OrgAdmin)
	if t == nil {
		return
	}
	id, ok := s.entityID(w, r)
	if !ok {
		return
	}
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		return s.Environments.DeleteQuota(r.Context(), tx, t.Org.ID, t.Org.CellID, id, t.actor(), logx.RequestID(r.Context()))
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	w.WriteHeader(204)
}

func (s *Server) startBlueprintTest(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.BlueprintWrite)
	if t == nil {
		return
	}
	for _, p := range []string{authz.EnvironmentWrite, authz.ChangeCreate} {
		if d := authz.Check(authz.Subject{Role: t.Role, Scopes: t.scopes()}, p); !d.Allowed {
			httpx.Fail(w, r, httpx.Errorf(403, "forbidden", "%s", d.Reason))
			return
		}
	}
	id, ok := s.entityID(w, r)
	if !ok {
		return
	}
	var in environment.TestRequest
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	var out *environment.BlueprintTest
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		out, err = s.Environments.StartTest(r.Context(), tx, t.Org.ID, t.Org.CellID, t.P.UserID, t.actor(), id, in, logx.RequestID(r.Context()))
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 201, out)
}

func (s *Server) listBlueprintTests(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.BlueprintRead)
	if t == nil {
		return
	}
	id, ok := s.entityID(w, r)
	if !ok {
		return
	}
	var out []environment.BlueprintTest
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		out, err = s.Environments.Tests(r.Context(), tx, id)
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, map[string]any{"items": out})
}

// createCustomEnvironment installs an environment from a custom architecture (CAP-ENV-008).
// The composition becomes a signed blueprint version, so the caller needs the rights to
// write and publish blueprints as well as to install environments.
func (s *Server) createCustomEnvironment(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.EnvironmentWrite)
	if t == nil {
		return
	}
	for _, p := range []string{authz.ChangeCreate, authz.BlueprintWrite, authz.BlueprintPublish} {
		if !t.can(p) {
			httpx.Fail(w, r, httpx.Errorf(403, "forbidden", "a custom architecture needs %s", p))
			return
		}
	}
	var in environment.CustomRequest
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Fail(w, r, err)
		return
	}
	in.DefaultTTL = s.settings(r, t).DefaultEnvironmentTTLHours
	var e *environment.Environment
	var bp *blueprint.Blueprint
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		if in.ProjectID != "" && ids.Valid(in.ProjectID) {
			if err := tenancy.CanUseProject(r.Context(), tx, in.ProjectID, t.P.UserID, t.Role); err != nil {
				return err
			}
		}
		var err error
		e, bp, err = s.Environments.CreateCustom(r.Context(), tx, t.Org.ID, t.Org.CellID, t.P.UserID, t.actor(), in, logx.RequestID(r.Context()))
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 201, map[string]any{"environment": e, "blueprint": bp})
}

// Hybrid environment members (CAP-ENV-009).
func (s *Server) listEnvironmentMembers(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.EnvironmentRead)
	if t == nil {
		return
	}
	id, ok := s.entityID(w, r)
	if !ok {
		return
	}
	var out []environment.Member
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		if _, err := s.Environments.Get(r.Context(), tx, id); err != nil {
			return err
		}
		var err error
		out, err = s.Environments.Members(r.Context(), tx, id)
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 200, map[string]any{"items": out})
}

func (s *Server) addEnvironmentMember(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeInto[environment.MemberInput](w, r)
	if !ok {
		return
	}
	t := s.org(w, r, authz.EnvironmentWrite)
	if t == nil {
		return
	}
	// Bringing an entity under or out of management changes its governance.
	if (in.Mode == "imported" || in.Mode == "customer_managed") && !t.can(authz.InventoryWrite) {
		httpx.Fail(w, r, httpx.Errorf(403, "forbidden", "%s members change the entity's management mode: needs %s", in.Mode, authz.InventoryWrite))
		return
	}
	id, ok := s.entityID(w, r)
	if !ok {
		return
	}
	var m *environment.Member
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		var err error
		m, err = s.Environments.AddMember(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), id, in)
		return err
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	httpx.JSON(w, 201, m)
}

func (s *Server) removeEnvironmentMember(w http.ResponseWriter, r *http.Request) {
	t := s.org(w, r, authz.EnvironmentWrite)
	if t == nil {
		return
	}
	id, ok := s.entityID(w, r)
	if !ok {
		return
	}
	if err := s.tx(r, t, func(tx pgx.Tx) error {
		return s.Environments.RemoveMember(r.Context(), tx, t.Org.ID, t.Org.CellID, t.actor(), id, r.PathValue("mid"))
	}); err != nil {
		httpx.Fail(w, r, mapErr(err))
		return
	}
	w.WriteHeader(204)
}
