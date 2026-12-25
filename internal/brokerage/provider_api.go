package brokerage

// Resource acquisition through provider APIs (CAP-BRK-008). A provider_api offering names a
// connection and one of its provisioning operations. A request is approved like the other
// methods (by someone other than the requester, two above the threshold); approval then
// creates a change on that connection, which goes through the change pipeline (policy, its own
// approvals, apply in a worker, independent verification). The request is fulfilled only when
// that change succeeds, with the change and its evidence recorded. AETHERION provisions through
// the provider's API; whatever the provider bills goes to the account behind the connection.

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/change"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/pkg/provider"
)

var paramKeyRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)

// checkProvision validates an offering's provisioning operation against its connection.
func (s *Service) checkProvision(ctx context.Context, tx pgx.Tx, p *Provision) error {
	if s.Changes == nil || s.Changes.Registry == nil {
		return fmt.Errorf("change service is not configured")
	}
	if !ids.Valid(p.ConnectionID) {
		return bad("provision.connection_id is required")
	}
	var prov, status string
	if err := tx.QueryRow(ctx, `SELECT provider, status FROM connections WHERE id=$1`, p.ConnectionID).Scan(&prov, &status); err != nil {
		return notFound("connection")
	}
	if status == "retired" {
		return conflict("connection is retired")
	}
	caps, ok := s.Changes.Registry.Describe(prov)
	if !ok {
		return bad("connection provider %s is not installed", prov)
	}
	if caps.Simulated {
		return bad("simulated connections cannot provision real resources")
	}
	var op *provider.OperationSpec
	for i := range caps.Operations {
		if caps.Operations[i].Name == p.Operation {
			op = &caps.Operations[i]
		}
	}
	if op == nil || op.Support != provider.Supported {
		return bad("%s does not offer a supported operation %q", prov, p.Operation)
	}
	if op.Destructive {
		return bad("%s is destructive; acquisition uses creating operations only", p.Operation)
	}
	if p.Params == nil {
		p.Params = map[string]any{}
	}
	if len(p.RequestParams) > 20 {
		return bad("at most 20 request_params")
	}
	known := map[string]bool{}
	for _, ps := range op.Params {
		known[ps.Name] = true
	}
	for _, k := range p.RequestParams {
		if !paramKeyRe.MatchString(k) || !known[k] {
			return bad("request_params: %s is not a parameter of %s", k, p.Operation)
		}
		if _, fixed := p.Params[k]; fixed {
			return bad("request_params: %s is already fixed by the offering", k)
		}
	}
	for k := range p.Params {
		if !known[k] {
			return bad("params: %s is not a parameter of %s", k, p.Operation)
		}
	}
	return nil
}

// requestParams merges the requester's values into the offering's fixed parameters.
func requestParams(p *Provision, in map[string]any) (map[string]any, error) {
	out := map[string]any{}
	for k, v := range p.Params {
		out[k] = v
	}
	for k, v := range in {
		if !slices.Contains(p.RequestParams, k) {
			return nil, bad("parameter %s cannot be set by a requester (allowed: %v)", k, p.RequestParams)
		}
		switch v.(type) {
		case string, float64, bool, int, int64:
		default:
			return nil, bad("parameter %s must be a string, number or boolean", k)
		}
		out[k] = v
	}
	for _, k := range p.RequestParams {
		if _, ok := out[k]; !ok {
			return nil, bad("parameter %s is required", k)
		}
	}
	return out, nil
}

// provision creates the change for an approved provider_api request.
func (s *Service) provision(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, q *Request) error {
	o, err := s.Offering(ctx, tx, q.OfferingID)
	if err != nil {
		return err
	}
	if o.Provision == nil {
		return conflict("offering no longer has a provisioning operation")
	}
	var raw []byte
	var userID *string
	if err := tx.QueryRow(ctx, `SELECT params, requester_user_id::text FROM brk_requests WHERE id=$1`, q.ID).Scan(&raw, &userID); err != nil {
		return err
	}
	var params map[string]any
	_ = json.Unmarshal(raw, &params)
	uid := ""
	if userID != nil {
		uid = *userID
	}
	project := ""
	if q.ProjectID != nil {
		project = *q.ProjectID
	}
	sp, err := tx.Begin(ctx)
	if err != nil {
		return err
	}
	c, _, err := s.Changes.Create(ctx, sp, tenantID, cellID, uid, q.RequestedBy, change.Request{ConnectionID: o.Provision.ConnectionID, Operation: o.Provision.Operation,
		Params: params, Title: "Acquire " + o.Name + " (brokerage request)", ProjectID: project, IdempotencyKey: "brokerage:" + q.ID, Origin: "brokerage"}, "brk_request:"+q.ID)
	if err != nil {
		_ = sp.Rollback(ctx)
		if err := s.transition(ctx, tx, tenantID, cellID, actor, q.ID, q.Status, "failed", "the change could not be created: "+err.Error()); err != nil {
			return err
		}
		return nil
	}
	if err := sp.Commit(ctx); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE brk_requests SET change_id=$2 WHERE id=$1`, q.ID, c.ID); err != nil {
		return err
	}
	if change.Terminal(c.Status) {
		return s.finishProvision(ctx, tx, tenantID, cellID, q.ID, c)
	}
	return s.transition(ctx, tx, tenantID, cellID, actor, q.ID, q.Status, "provisioning", "change "+c.ID)
}

func (s *Service) onChangeTerminal(ctx context.Context, tx pgx.Tx, tenantID, cellID, changeID, status string) error {
	var id string
	err := tx.QueryRow(ctx, `SELECT id::text FROM brk_requests WHERE change_id=$1 AND status='provisioning'`, changeID).Scan(&id)
	if err == pgx.ErrNoRows {
		return nil
	}
	if err != nil {
		return err
	}
	c, err := s.Changes.Get(ctx, tx, changeID)
	if err != nil {
		return err
	}
	return s.finishProvision(ctx, tx, tenantID, cellID, id, c)
}

func (s *Service) finishProvision(ctx context.Context, tx pgx.Tx, tenantID, cellID, id string, c *change.Change) error {
	var from string
	if err := tx.QueryRow(ctx, `SELECT status FROM brk_requests WHERE id=$1`, id).Scan(&from); err != nil {
		return err
	}
	if c.Status != change.StatusSucceeded {
		return s.transition(ctx, tx, tenantID, cellID, "system:brokerage", id, from, "failed", "change "+c.ID+" ended "+c.Status)
	}
	ref := ""
	if c.TargetEntityID != nil {
		ref = "entity:" + *c.TargetEntityID
	}
	var plan struct {
		TargetRef string `json:"target_ref"`
	}
	if json.Unmarshal(c.Plan, &plan) == nil && plan.TargetRef != "" {
		ref = plan.TargetRef
	}
	evidence := "change " + c.ID + " succeeded and was verified"
	if c.EvidenceID != nil {
		evidence += "; evidence " + *c.EvidenceID
	}
	if _, err := tx.Exec(ctx, `UPDATE brk_requests SET external_reference=$2, evidence=$3 WHERE id=$1`, id, ref, evidence); err != nil {
		return err
	}
	return s.transition(ctx, tx, tenantID, cellID, "system:brokerage", id, from, "fulfilled", evidence)
}
