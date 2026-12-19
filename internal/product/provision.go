package product

// Product infrastructure (CAP-RPF-005, CAP-RPF-006, CAP-S2P-009): environments for an accepted
// product are installed in the product's project, only from blueprints that fit the accepted
// architecture, and only on connections the project may use (managed resources need an
// approved allocation). A stage environment is bound to the service's delivery path so that
// deployments upgrade it.

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/blueprint"
	"github.com/aetherion/aetherion/internal/delivery"
	"github.com/aetherion/aetherion/internal/environment"
)

// ProvisionInput installs one environment for the product.
type ProvisionInput struct {
	Stage            string            `json:"stage"` // e.g. staging, production
	Type             string            `json:"type,omitempty"`
	Blueprint        string            `json:"blueprint"`
	BlueprintVersion string            `json:"blueprint_version,omitempty"`
	Inputs           map[string]any    `json:"inputs,omitempty"`
	Bindings         map[string]string `json:"bindings"`
	TTLHours         int               `json:"ttl_hours,omitempty"`
	// ReleaseInput, when set, binds the stage to this environment: deployments set the input.
	ReleaseInput  string `json:"release_input,omitempty"`
	ValueTemplate string `json:"value_template,omitempty"`
}

// Provisioned is the result.
type Provisioned struct {
	Environment *environment.Environment `json:"environment"`
	Target      *delivery.StageTarget    `json:"stage_target,omitempty"`
}

// Provision installs an environment for an accepted product.
func (s *Service) Provision(ctx context.Context, tx pgx.Tx, tenantID, cellID, userID, actor, ideaID string, in ProvisionInput, requestID string) (*Provisioned, error) {
	x, err := s.GetIdea(ctx, tx, ideaID)
	if err != nil {
		return nil, err
	}
	if x.Status != "accepted" || x.ServiceID == nil || x.ProjectID == nil {
		return nil, conflict("accept an architecture first; infrastructure follows the accepted architecture")
	}
	if !keyRe.MatchString(in.Stage) {
		return nil, bad("stage must be a lowercase name such as staging or production")
	}
	typ := in.Type
	switch {
	case in.Stage == "production" || in.Stage == "staging":
		if typ != "" && typ != in.Stage {
			return nil, bad("the %s stage runs in a %s environment", in.Stage, in.Stage)
		}
		typ = in.Stage
	case typ == "":
		typ = "development"
	}
	bp, err := s.Blueprints.Resolve(ctx, tx, in.Blueprint, in.BlueprintVersion)
	if err != nil {
		return nil, bad("blueprint %s not found (only published versions can be installed)", in.Blueprint)
	}
	spec, err := blueprint.FromJSON(bp.Spec)
	if err != nil {
		return nil, err
	}
	// Blueprint selection (CAP-RPF-006): only providers the accepted architecture has.
	allowed := strs(x.Decision["providers"])
	var outside []string
	for _, b := range spec.Bindings {
		if !slices.Contains(allowed, b.Provider) {
			outside = append(outside, b.Provider)
		}
	}
	if len(outside) > 0 {
		return nil, bad("blueprint %s uses %s, which the accepted architecture (%s) does not include", bp.Name, strings.Join(slices.Compact(outside), ", "), strings.Join(allowed, ", "))
	}
	env, err := s.Environments.Create(ctx, tx, tenantID, cellID, userID, actor, environment.Request{Name: x.Name + "-" + in.Stage, Type: typ, BlueprintID: bp.ID,
		Inputs: in.Inputs, Bindings: in.Bindings, TTLHours: in.TTLHours, ProjectID: *x.ProjectID}, requestID)
	if err != nil {
		return nil, fmt.Errorf("environment: %w", err)
	}
	out := &Provisioned{Environment: env}
	if in.ReleaseInput != "" {
		path, err := s.Delivery.GetPath(ctx, tx, *x.ServiceID)
		if err != nil {
			return nil, err
		}
		if !path.Configured {
			stages := []string{"staging", "production"}
			if !slices.Contains(stages, in.Stage) {
				stages = []string{in.Stage}
			}
			if _, err := s.Delivery.PutPath(ctx, tx, tenantID, cellID, actor, *x.ServiceID, delivery.PromotionPath{Stages: stages}); err != nil {
				return nil, err
			}
		}
		if out.Target, err = s.Delivery.PutStageTarget(ctx, tx, tenantID, cellID, actor, *x.ServiceID, in.Stage,
			delivery.StageTargetInput{EnvironmentID: env.ID, Input: in.ReleaseInput, ValueTemplate: in.ValueTemplate}); err != nil {
			return nil, err
		}
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "product_environment.provisioned", "product_idea:"+ideaID,
		map[string]any{"environment_id": env.ID, "stage": in.Stage, "blueprint": bp.Name + "@" + bp.Version, "project_id": *x.ProjectID}); err != nil {
		return nil, err
	}
	return out, nil
}
