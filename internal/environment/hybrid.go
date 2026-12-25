package environment

// Configuration modes beyond ready-to-run and guided installs:
//
// Custom architecture (CAP-ENV-008): the person composes the environment's bindings,
// inputs and resources directly instead of picking a published blueprint. The composition is
// validated against the installed providers like any blueprint, kept as a signed blueprint
// version named custom-<environment> (tagged "custom"), and installed through the normal
// path, so plans, change policy, approvals, verification, upgrade and teardown all apply.
//
// Hybrid (CAP-ENV-009): an environment also lists what it uses but AETHERION does not
// create. Each member has a mode:
//   - observed: an inventory entity AETHERION watches but does not change on the
//     environment's behalf (freshness is shown);
//   - imported: an existing inventory entity brought under AETHERION's management
//     (its management mode becomes imported; teardown leaves it in place);
//   - customer_managed: an inventory entity the customer operates (its management mode
//     becomes external, and the change pipeline refuses changes to external entities);
//   - external: an endpoint outside AETHERION (a URL or host:port), recorded only.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/blueprint"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
)

// CustomRequest installs an environment from a custom architecture.
type CustomRequest struct {
	Name         string            `json:"name"`
	Type         string            `json:"type"`
	ProjectID    string            `json:"project_id,omitempty"`
	TTLHours     int               `json:"ttl_hours,omitempty"`
	Description  string            `json:"description,omitempty"`
	Architecture blueprint.Spec    `json:"architecture"` // bindings, inputs and resources; metadata is set by the platform
	Inputs       map[string]any    `json:"inputs,omitempty"`
	Bindings     map[string]string `json:"bindings"`
	Exclude      []string          `json:"exclude,omitempty"`
	DefaultTTL   int               `json:"-"` // organisation default
}

// CreateCustom validates the composition, records it as a signed blueprint version and
// installs the environment from it.
func (s *Service) CreateCustom(ctx context.Context, tx pgx.Tx, tenantID, cellID, userID, actor string, r CustomRequest, requestID string) (*Environment, *blueprint.Blueprint, error) {
	if !nameRe.MatchString(r.Name) || len(r.Name) > 55 {
		return nil, nil, invalid("name must match %s (at most 55 characters)", nameRe)
	}
	if !slices.Contains(blueprint.EnvironmentTypes, r.Type) {
		return nil, nil, invalid("type must be one of %s", strings.Join(blueprint.EnvironmentTypes, ", "))
	}
	if len(r.Description) > 500 {
		return nil, nil, invalid("description is limited to 500 characters")
	}
	spec := r.Architecture
	if len(spec.Resources) == 0 {
		return nil, nil, invalid("a custom architecture needs at least one resource")
	}
	name := "custom-" + r.Name
	var n int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM blueprints WHERE name=$1`, name).Scan(&n); err != nil {
		return nil, nil, err
	}
	spec.APIVersion, spec.Kind = blueprint.APIVersion, "Blueprint"
	desc := r.Description
	if desc == "" {
		desc = "Custom architecture composed for environment " + r.Name
	}
	spec.Metadata = blueprint.Metadata{Name: name, Version: fmt.Sprintf("1.0.%d", n), Title: "Custom: " + r.Name, Description: desc, Owner: actor, Tags: []string{"custom"}}
	spec.Constraints.EnvironmentTypes = []string{r.Type}
	if err := blueprint.Validate(&spec, s.Registry); err != nil {
		return nil, nil, err
	}
	digest, canon, err := blueprint.Digest(&spec)
	if err != nil {
		return nil, nil, err
	}
	bp, err := s.Blueprints.Create(ctx, tx, tenantID, cellID, userID, actor, &spec, digest, canon, requestID)
	if err != nil {
		return nil, nil, err
	}
	if bp, err = s.Blueprints.Publish(ctx, tx, tenantID, cellID, bp.ID, userID, actor, requestID); err != nil {
		return nil, nil, err
	}
	e, err := s.Create(ctx, tx, tenantID, cellID, userID, actor, Request{Name: r.Name, Type: r.Type, BlueprintID: bp.ID, Inputs: r.Inputs, Bindings: r.Bindings,
		TTLHours: r.TTLHours, ProjectID: r.ProjectID, Exclude: r.Exclude, DefaultTTLHours: r.DefaultTTL}, requestID)
	if err != nil {
		return nil, nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "environment.custom_architecture", Target: "environment:" + e.ID,
		Payload: map[string]any{"blueprint_id": bp.ID, "blueprint": name, "version": bp.Version, "digest": digest, "resources": len(spec.Resources)}}); err != nil {
		return nil, nil, err
	}
	return e, bp, nil
}

// Member modes.
var MemberModes = []string{"observed", "imported", "customer_managed", "external"}

// MemberInput adds a member that the environment uses but does not create.
type MemberInput struct {
	Mode     string `json:"mode"`
	EntityID string `json:"entity_id,omitempty"`
	Endpoint string `json:"endpoint,omitempty"` // external: https URL or host:port
	Name     string `json:"name,omitempty"`
	Owner    string `json:"owner,omitempty"` // customer_managed: who operates it
	Note     string `json:"note,omitempty"`
}

// Member is one non-blueprint member of an environment.
type Member struct {
	ID         string     `json:"id"`
	Mode       string     `json:"mode"`
	EntityID   *string    `json:"entity_id,omitempty"`
	EntityType *string    `json:"entity_type,omitempty"`
	Endpoint   *string    `json:"endpoint,omitempty"`
	Name       string     `json:"name"`
	Owner      string     `json:"owner,omitempty"`
	Note       string     `json:"note,omitempty"`
	LastSeen   *time.Time `json:"last_seen,omitempty"`
	Stale      bool       `json:"stale"`
	Management *string    `json:"management_mode,omitempty"`
	CreatedBy  string     `json:"created_by"`
	CreatedAt  time.Time  `json:"created_at"`
}

const staleAfter = 24 * time.Hour

func validEndpoint(s string) bool {
	if u, err := url.Parse(s); err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" && u.User == nil {
		return true
	}
	h, p, err := net.SplitHostPort(s)
	if err != nil || h == "" {
		return false
	}
	n, err := strconv.Atoi(p)
	return err == nil && n > 0 && n < 65536 && !strings.ContainsAny(h, "/@ ")
}

// AddMember records a member; imported and customer-managed members also set the entity's
// management mode.
func (s *Service) AddMember(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, envID string, in MemberInput) (*Member, error) {
	e, err := s.Get(ctx, tx, envID)
	if err != nil {
		return nil, err
	}
	if e.Status == StatusTornDown || e.Status == StatusTearingDown {
		return nil, conflict("environment is %s", e.Status)
	}
	if !slices.Contains(MemberModes, in.Mode) {
		return nil, invalid("mode must be one of %s", strings.Join(MemberModes, ", "))
	}
	if len(in.Name) > 120 || len(in.Owner) > 200 || len(in.Note) > 1000 {
		return nil, invalid("name at most 120, owner at most 200, note at most 1000 characters")
	}
	var entity *string
	var endpoint *string
	name := strings.TrimSpace(in.Name)
	if in.Mode == "external" {
		if in.EntityID != "" || !validEndpoint(in.Endpoint) || len(in.Endpoint) > 500 {
			return nil, invalid("an external member is an endpoint (http(s) URL or host:port), not an inventory entity")
		}
		if name == "" {
			return nil, invalid("an external member needs a name")
		}
		endpoint = &in.Endpoint
	} else {
		if in.Endpoint != "" || !ids.Valid(in.EntityID) {
			return nil, invalid("a %s member is an inventory entity (entity_id)", in.Mode)
		}
		var ename, mode string
		if err := tx.QueryRow(ctx, `SELECT name, management_mode FROM entities WHERE id=$1 AND lifecycle_state <> 'deleted'`, in.EntityID).Scan(&ename, &mode); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, invalid("entity not found")
			}
			return nil, err
		}
		if mode == "retired" {
			return nil, conflict("entity is retired")
		}
		if name == "" {
			name = ename
		}
		entity = &in.EntityID
		switch in.Mode {
		case "customer_managed":
			if strings.TrimSpace(in.Owner) == "" {
				return nil, invalid("a customer-managed member names who operates it (owner)")
			}
			if _, err := tx.Exec(ctx, `UPDATE entities SET management_mode='external', owner_ref=$2, governed_at=now(), governed_by=$3 WHERE id=$1`, in.EntityID, in.Owner, actor); err != nil {
				return nil, err
			}
		case "imported":
			if _, err := tx.Exec(ctx, `UPDATE entities SET management_mode='imported', governed_at=now(), governed_by=$2 WHERE id=$1`, in.EntityID, actor); err != nil {
				return nil, err
			}
		}
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO environment_members (id,tenant_id,cell_id,environment_id,mode,entity_id,endpoint,name,owner,note,created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, id, tenantID, cellID, envID, in.Mode, entity, endpoint, name, in.Owner, in.Note, actor); err != nil {
		if strings.Contains(err.Error(), "environment_members_entity") {
			return nil, conflict("the entity is already a member of this environment")
		}
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "environment.member_added", Target: "environment:" + envID,
		Payload: map[string]any{"member_id": id, "mode": in.Mode, "entity_id": entity, "endpoint": endpoint, "owner": in.Owner}}); err != nil {
		return nil, err
	}
	ms, err := s.Members(ctx, tx, envID)
	if err != nil {
		return nil, err
	}
	for _, m := range ms {
		if m.ID == id {
			return &m, nil
		}
	}
	return nil, errors.New("member not found after insert")
}

// Members lists an environment's current members with the freshness of their entities.
func (s *Service) Members(ctx context.Context, tx pgx.Tx, envID string) ([]Member, error) {
	rows, err := tx.Query(ctx, `SELECT m.id::text, m.mode, m.entity_id::text, e.type, m.endpoint, m.name, m.owner, m.note, e.last_seen, e.management_mode, m.created_by, m.created_at
		FROM environment_members m LEFT JOIN entities e ON e.id=m.entity_id WHERE m.environment_id=$1 AND m.removed_at IS NULL ORDER BY m.created_at`, envID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Member, error) {
		var m Member
		err := r.Scan(&m.ID, &m.Mode, &m.EntityID, &m.EntityType, &m.Endpoint, &m.Name, &m.Owner, &m.Note, &m.LastSeen, &m.Management, &m.CreatedBy, &m.CreatedAt)
		m.Stale = m.LastSeen != nil && time.Since(*m.LastSeen) > staleAfter
		return m, err
	})
}

// RemoveMember detaches a member. Management modes are left as they are; change them on the
// entity if the resource's status changed.
func (s *Service) RemoveMember(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, envID, memberID string) error {
	if !ids.Valid(memberID) {
		return invalid("member not found")
	}
	tag, err := tx.Exec(ctx, `UPDATE environment_members SET removed_at=now() WHERE id=$1 AND environment_id=$2 AND removed_at IS NULL`, memberID, envID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return db.NotFound(pgx.ErrNoRows)
	}
	_, err = audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "environment.member_removed", Target: "environment:" + envID,
		Payload: map[string]any{"member_id": memberID}})
	return err
}
