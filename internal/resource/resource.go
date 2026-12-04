// Package resource implements the resource and product factory foundations (CAP-RPF-001..004,
// 009, 012, 013): connections onboarded as resources with an explicit owner and rights record,
// allocations to projects under explicit, separated authorization, availability, lifecycle
// (onboard → allocate → reclaim → retire) and owner-facing usage reporting.
package resource

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/events"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
)

// Error is a domain error with an HTTP-like class (400, 403, 409).
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func invalid(f string, a ...any) error   { return &Error{400, fmt.Sprintf(f, a...)} }
func forbidden(f string, a ...any) error { return &Error{403, fmt.Sprintf(f, a...)} }
func conflict(f string, a ...any) error  { return &Error{409, fmt.Sprintf(f, a...)} }

// Kinds of resources.
var Kinds = []string{"infrastructure", "data", "platform", "service"}

// Rights records who holds which rights (CAP-RPF-012). Every field is required: the platform never
// assumes ownership on anyone's behalf.
type Rights struct {
	IP             string `json:"ip"`
	Data           string `json:"data"`
	Infrastructure string `json:"infrastructure"`
	Notes          string `json:"notes,omitempty"`
}

// Resource is an onboarded connection.
type Resource struct {
	ID             string       `json:"id"`
	ConnectionID   string       `json:"connection_id"`
	ConnectionName string       `json:"connection_name"`
	Provider       string       `json:"provider"`
	Tier           string       `json:"tier"`
	Name           string       `json:"name"`
	Kind           string       `json:"kind"`
	OwnerParty     string       `json:"owner_party"`
	OwnerContact   string       `json:"owner_contact"`
	Description    string       `json:"description"`
	Rights         Rights       `json:"rights"`
	MaxAllocations *int         `json:"max_allocations,omitempty"`
	Status         string       `json:"status"`
	RetiredReason  *string      `json:"retired_reason,omitempty"`
	Availability   string       `json:"availability"`
	Active         int          `json:"active_allocations"`
	Pending        int          `json:"pending_allocations"`
	LiveEnvs       int          `json:"live_environments"`
	CreatedAt      time.Time    `json:"created_at"`
	Cost           CostFields   `json:"cost"`
	Allocations    []Allocation `json:"allocations,omitempty"`
	Usage          *Usage       `json:"usage,omitempty"`
}

// Allocation grants a project the use of a resource.
type Allocation struct {
	ID           string     `json:"id"`
	ResourceID   string     `json:"resource_id"`
	ResourceName string     `json:"resource_name"`
	ProjectID    string     `json:"project_id"`
	ProjectSlug  string     `json:"project_slug"`
	Purpose      string     `json:"purpose"`
	Status       string     `json:"status"`
	RequestedBy  *string    `json:"requested_by,omitempty"`
	DecidedBy    *string    `json:"decided_by,omitempty"`
	DecisionNote *string    `json:"decision_note,omitempty"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
	LiveEnvs     int        `json:"live_environments"`
	CreatedAt    time.Time  `json:"created_at"`
	DecidedAt    *time.Time `json:"decided_at,omitempty"`
	EndedAt      *time.Time `json:"ended_at,omitempty"`
}

// Usage is what the resource owner sees (CAP-RPF-013).
type Usage struct {
	WindowDays        int            `json:"window_days"`
	Changes           int            `json:"changes"`
	Succeeded         int            `json:"succeeded"`
	Failed            int            `json:"failed"`
	SuccessRate       *float64       `json:"success_rate,omitempty"`
	EnvironmentsTotal int            `json:"environments_total"`
	ByProject         []ProjectUsage `json:"by_project"`
}

// ProjectUsage breaks usage down by project.
type ProjectUsage struct {
	ProjectID   string `json:"project_id"`
	ProjectSlug string `json:"project_slug"`
	Changes     int    `json:"changes"`
	LiveEnvs    int    `json:"live_environments"`
}

// Service manages resources and allocations.
type Service struct{ DB *db.DB }

// OnboardRequest registers a connection as a resource.
type OnboardRequest struct {
	ConnectionID   string `json:"connection_id"`
	Name           string `json:"name"`
	Kind           string `json:"kind"`
	OwnerParty     string `json:"owner_party"`
	OwnerContact   string `json:"owner_contact"`
	Description    string `json:"description"`
	Rights         Rights `json:"rights"`
	MaxAllocations *int   `json:"max_allocations,omitempty"`
}

const liveOnConn = `e.status<>'torn_down' AND EXISTS (SELECT 1 FROM jsonb_each_text(e.bindings) b WHERE b.value = %s::text)`

// Onboard registers a connection as a resource with an explicit owner and rights record.
func (s *Service) Onboard(ctx context.Context, tx pgx.Tx, tenantID, cellID, userID, actor string, r OnboardRequest, requestID string) (*Resource, error) {
	if !ids.Valid(r.ConnectionID) {
		return nil, invalid("connection_id is required")
	}
	r.Name = strings.TrimSpace(r.Name)
	if r.Name == "" || len(r.Name) > 100 {
		return nil, invalid("name is required (max 100 characters)")
	}
	if r.Kind == "" {
		r.Kind = "infrastructure"
	}
	if !slices.Contains(Kinds, r.Kind) {
		return nil, invalid("kind must be one of %s", strings.Join(Kinds, ", "))
	}
	if strings.TrimSpace(r.OwnerParty) == "" || len(r.OwnerParty) > 200 {
		return nil, invalid("owner_party is required: who provides this resource")
	}
	if strings.TrimSpace(r.Rights.IP) == "" || strings.TrimSpace(r.Rights.Data) == "" || strings.TrimSpace(r.Rights.Infrastructure) == "" {
		return nil, invalid("rights.ip, rights.data and rights.infrastructure are all required: ownership is never assumed")
	}
	if len(r.Description) > 1000 || len(r.OwnerContact) > 200 || len(r.Rights.Notes) > 1000 {
		return nil, invalid("description, owner_contact or rights.notes too long")
	}
	if r.MaxAllocations != nil && (*r.MaxAllocations < 1 || *r.MaxAllocations > 10000) {
		return nil, invalid("max_allocations must be between 1 and 10000")
	}
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM connections WHERE id=$1 AND tenant_id=$2)`, r.ConnectionID, tenantID).Scan(&exists); err != nil {
		return nil, err
	}
	if !exists {
		return nil, invalid("connection not found")
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO resources(id,tenant_id,cell_id,connection_id,name,kind,owner_party,owner_contact,description,rights,max_allocations,created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`, id, tenantID, cellID, r.ConnectionID, r.Name, r.Kind, r.OwnerParty, r.OwnerContact,
		r.Description, r.Rights, r.MaxAllocations, userID); err != nil {
		if db.IsUniqueViolation(err) {
			return nil, conflict("this connection or name is already onboarded as a resource")
		}
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "resource.onboard", Target: "resource:" + id,
		Outcome: "success", RequestID: requestID, Payload: map[string]any{"connection_id": r.ConnectionID, "name": r.Name, "owner_party": r.OwnerParty, "rights": r.Rights}}); err != nil {
		return nil, err
	}
	if _, err := events.Publish(ctx, tx, tenantID, cellID, "resource.onboarded", requestID, "", map[string]any{"resource_id": id}); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

const resCols = `r.id,r.connection_id,c.name,c.provider,c.tier,r.name,r.kind,r.owner_party,r.owner_contact,r.description,r.rights,r.max_allocations,
	r.status,r.retired_reason,r.created_at,c.status,
	(SELECT count(*) FROM resource_allocations a WHERE a.resource_id=r.id AND a.status='active' AND (a.expires_at IS NULL OR a.expires_at > now())),
	(SELECT count(*) FROM resource_allocations a WHERE a.resource_id=r.id AND a.status='requested'),
	(SELECT count(*) FROM environments e WHERE e.status<>'torn_down' AND EXISTS (SELECT 1 FROM jsonb_each_text(e.bindings) b WHERE b.value = r.connection_id::text)),
	r.cost_center, r.chargeback_code, r.monthly_cost::float8, r.cost_currency`

// CostFields are a resource's cost attribution fields (CAP-RES-010).
type CostFields struct {
	CostCenter     string   `json:"cost_center"`
	ChargebackCode string   `json:"chargeback_code"`
	MonthlyCost    *float64 `json:"monthly_cost,omitempty"`
	Currency       string   `json:"currency,omitempty"`
}

func scan(row pgx.Row) (*Resource, error) {
	x := &Resource{}
	var connStatus string
	if err := row.Scan(&x.ID, &x.ConnectionID, &x.ConnectionName, &x.Provider, &x.Tier, &x.Name, &x.Kind, &x.OwnerParty, &x.OwnerContact, &x.Description,
		&x.Rights, &x.MaxAllocations, &x.Status, &x.RetiredReason, &x.CreatedAt, &connStatus, &x.Active, &x.Pending, &x.LiveEnvs,
		&x.Cost.CostCenter, &x.Cost.ChargebackCode, &x.Cost.MonthlyCost, &x.Cost.Currency); err != nil {
		return nil, err
	}
	// Availability (CAP-RPF-003): lifecycle first, then connection health, then capacity.
	switch {
	case x.Status != "available":
		x.Availability = x.Status
	case connStatus != "connected":
		x.Availability = "unhealthy"
	case x.MaxAllocations != nil && x.Active >= *x.MaxAllocations:
		x.Availability = "fully_allocated"
	default:
		x.Availability = "available"
	}
	return x, nil
}

// finalize completes reclaims whose project no longer runs environments on the resource.
func (s *Service) finalize(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `UPDATE resource_allocations a SET status='reclaimed', ended_at=now()
		FROM resources r WHERE r.id=a.resource_id AND a.status='reclaiming' AND NOT EXISTS (
			SELECT 1 FROM environments e WHERE e.project_id=a.project_id AND `+fmt.Sprintf(liveOnConn, "r.connection_id")+`)`)
	return err
}

// List lists resources with availability.
func (s *Service) List(ctx context.Context, tx pgx.Tx, includeRetired bool) ([]Resource, error) {
	if err := s.finalize(ctx, tx); err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT `+resCols+` FROM resources r JOIN connections c ON c.id=r.connection_id
		WHERE ($1 OR r.status<>'retired') ORDER BY r.name`, includeRetired)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Resource{}
	for rows.Next() {
		x, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *x)
	}
	return out, rows.Err()
}

// Get loads a resource with its allocations and usage report.
func (s *Service) Get(ctx context.Context, tx pgx.Tx, id string) (*Resource, error) {
	if err := s.finalize(ctx, tx); err != nil {
		return nil, err
	}
	x, err := scan(tx.QueryRow(ctx, `SELECT `+resCols+` FROM resources r JOIN connections c ON c.id=r.connection_id WHERE r.id=$1`, id))
	if err != nil {
		return nil, db.NotFound(err)
	}
	if x.Allocations, err = s.allocations(ctx, tx, "a.resource_id=$1", id); err != nil {
		return nil, err
	}
	u := &Usage{WindowDays: 30, ByProject: []ProjectUsage{}}
	if err := tx.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE status='succeeded'),
		count(*) FILTER (WHERE status IN ('failed','verification_failed','inconclusive'))
		FROM change_requests WHERE connection_id=$1 AND created_at > now() - interval '30 days'`, x.ConnectionID).Scan(&u.Changes, &u.Succeeded, &u.Failed); err != nil {
		return nil, err
	}
	if done := u.Succeeded + u.Failed; done > 0 {
		r := float64(u.Succeeded) / float64(done)
		u.SuccessRate = &r
	}
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM environments e WHERE EXISTS (SELECT 1 FROM jsonb_each_text(e.bindings) b WHERE b.value=$1::text)`,
		x.ConnectionID).Scan(&u.EnvironmentsTotal); err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT p.id, p.slug,
		(SELECT count(*) FROM change_requests c WHERE c.connection_id=$1 AND c.project_id=p.id AND c.created_at > now() - interval '30 days'),
		(SELECT count(*) FROM environments e WHERE e.project_id=p.id AND `+fmt.Sprintf(liveOnConn, "$1")+`)
		FROM projects p WHERE p.id IN (SELECT project_id FROM resource_allocations WHERE resource_id=$2) ORDER BY p.slug`, x.ConnectionID, id)
	if err != nil {
		return nil, err
	}
	u.ByProject, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (ProjectUsage, error) {
		var p ProjectUsage
		return p, r.Scan(&p.ProjectID, &p.ProjectSlug, &p.Changes, &p.LiveEnvs)
	})
	if err != nil {
		return nil, err
	}
	x.Usage = u
	return x, nil
}

func (s *Service) allocations(ctx context.Context, tx pgx.Tx, where string, args ...any) ([]Allocation, error) {
	rows, err := tx.Query(ctx, `SELECT a.id,a.resource_id,r.name,a.project_id,p.slug,a.purpose,
		CASE WHEN a.status='active' AND a.expires_at IS NOT NULL AND a.expires_at <= now() THEN 'expired' ELSE a.status END,
		a.requested_by::text,a.decided_by::text,a.decision_note,a.expires_at,
		(SELECT count(*) FROM environments e WHERE e.project_id=a.project_id AND `+fmt.Sprintf(liveOnConn, "r.connection_id")+`),
		a.created_at,a.decided_at,a.ended_at
		FROM resource_allocations a JOIN resources r ON r.id=a.resource_id JOIN projects p ON p.id=a.project_id
		WHERE `+where+` ORDER BY a.created_at DESC`, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Allocation, error) {
		var a Allocation
		return a, r.Scan(&a.ID, &a.ResourceID, &a.ResourceName, &a.ProjectID, &a.ProjectSlug, &a.Purpose, &a.Status, &a.RequestedBy, &a.DecidedBy,
			&a.DecisionNote, &a.ExpiresAt, &a.LiveEnvs, &a.CreatedAt, &a.DecidedAt, &a.EndedAt)
	})
}

// Allocations lists allocations, optionally by status.
func (s *Service) Allocations(ctx context.Context, tx pgx.Tx, status string) ([]Allocation, error) {
	if err := s.finalize(ctx, tx); err != nil {
		return nil, err
	}
	return s.allocations(ctx, tx, "($1='' OR a.status=$1)", status)
}

// AllocationRequest asks for a project's use of a resource.
type AllocationRequest struct {
	ProjectID string     `json:"project_id"`
	Purpose   string     `json:"purpose"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

// RequestAllocation records a request; it grants nothing until a different person approves it.
func (s *Service) RequestAllocation(ctx context.Context, tx pgx.Tx, tenantID, cellID, userID, actor, resourceID string, r AllocationRequest, requestID string) (*Allocation, error) {
	if !ids.Valid(r.ProjectID) {
		return nil, invalid("project_id is required")
	}
	if p := strings.TrimSpace(r.Purpose); p == "" || len(p) > 500 {
		return nil, invalid("purpose is required (max 500 characters)")
	}
	if r.ExpiresAt != nil && r.ExpiresAt.Before(time.Now()) {
		return nil, invalid("expires_at must be in the future")
	}
	var status string
	if err := tx.QueryRow(ctx, `SELECT status FROM resources WHERE id=$1 AND tenant_id=$2 FOR UPDATE`, resourceID, tenantID).Scan(&status); err != nil {
		return nil, db.NotFound(err)
	}
	if status != "available" {
		return nil, conflict("resource is %s; it cannot be allocated", status)
	}
	var ok bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM projects WHERE id=$1 AND tenant_id=$2)`, r.ProjectID, tenantID).Scan(&ok); err != nil {
		return nil, err
	}
	if !ok {
		return nil, invalid("project not found")
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO resource_allocations(id,tenant_id,cell_id,resource_id,project_id,purpose,requested_by,expires_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`, id, tenantID, cellID, resourceID, r.ProjectID, strings.TrimSpace(r.Purpose), userID, r.ExpiresAt); err != nil {
		if db.IsUniqueViolation(err) {
			return nil, conflict("this project already has an open allocation for this resource")
		}
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "resource.allocation_requested", Target: "resource:" + resourceID,
		Outcome: "success", RequestID: requestID, Payload: map[string]any{"allocation_id": id, "project_id": r.ProjectID, "purpose": r.Purpose}}); err != nil {
		return nil, err
	}
	return s.allocation(ctx, tx, id)
}

func (s *Service) allocation(ctx context.Context, tx pgx.Tx, id string) (*Allocation, error) {
	as, err := s.allocations(ctx, tx, "a.id=$1", id)
	if err != nil {
		return nil, err
	}
	if len(as) == 0 {
		return nil, db.ErrNotFound
	}
	return &as[0], nil
}

// Decide approves or rejects a requested allocation. The requester can never decide their own
// request (separation of duties); capacity is enforced on approval.
func (s *Service) Decide(ctx context.Context, tx pgx.Tx, tenantID, cellID, userID, actor, allocationID string, approve bool, note, requestID string) (*Allocation, error) {
	var status, resourceID string
	var requester *string
	if err := tx.QueryRow(ctx, `SELECT status,resource_id,requested_by::text FROM resource_allocations WHERE id=$1 AND tenant_id=$2 FOR UPDATE`,
		allocationID, tenantID).Scan(&status, &resourceID, &requester); err != nil {
		return nil, db.NotFound(err)
	}
	if status != "requested" {
		return nil, conflict("allocation is already %s", status)
	}
	if requester != nil && *requester == userID {
		return nil, forbidden("you requested this allocation; another person must decide it")
	}
	next := "rejected"
	if approve {
		next = "active"
		var max *int
		var rstatus string
		var active int
		if err := tx.QueryRow(ctx, `SELECT r.status, r.max_allocations, (SELECT count(*) FROM resource_allocations a WHERE a.resource_id=r.id AND a.status='active'
			AND (a.expires_at IS NULL OR a.expires_at > now())) FROM resources r WHERE r.id=$1 FOR UPDATE`, resourceID).Scan(&rstatus, &max, &active); err != nil {
			return nil, err
		}
		if rstatus != "available" {
			return nil, conflict("resource is %s", rstatus)
		}
		if max != nil && active >= *max {
			return nil, conflict("resource is fully allocated (%d of %d)", active, *max)
		}
	}
	if len(note) > 500 {
		return nil, invalid("note too long")
	}
	if _, err := tx.Exec(ctx, `UPDATE resource_allocations SET status=$2, decided_by=$3, decision_note=NULLIF($4,''), decided_at=now() WHERE id=$1`,
		allocationID, next, userID, note); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "resource.allocation_" + map[bool]string{true: "approved", false: "rejected"}[approve],
		Target: "resource:" + resourceID, Outcome: "success", RequestID: requestID, Payload: map[string]any{"allocation_id": allocationID, "note": note}}); err != nil {
		return nil, err
	}
	if _, err := events.Publish(ctx, tx, tenantID, cellID, "resource.allocation_decided", requestID, "", map[string]any{"allocation_id": allocationID, "status": next}); err != nil {
		return nil, err
	}
	return s.allocation(ctx, tx, allocationID)
}

// Reclaim ends an allocation. New environments are refused at once; the allocation is reclaimed
// when the project no longer runs environments on the resource.
func (s *Service) Reclaim(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, allocationID, reason, requestID string) (*Allocation, error) {
	var status, resourceID string
	if err := tx.QueryRow(ctx, `SELECT status,resource_id FROM resource_allocations WHERE id=$1 AND tenant_id=$2 FOR UPDATE`, allocationID, tenantID).Scan(&status, &resourceID); err != nil {
		return nil, db.NotFound(err)
	}
	switch status {
	case "active":
	case "requested":
		status = "rejected"
	default:
		return nil, conflict("allocation is already %s", status)
	}
	next := "reclaiming"
	if status == "rejected" {
		next = "rejected"
	}
	if _, err := tx.Exec(ctx, `UPDATE resource_allocations SET status=$2, decision_note=COALESCE(decision_note, NULLIF($3,'')) WHERE id=$1`, allocationID, next, reason); err != nil {
		return nil, err
	}
	if err := s.finalize(ctx, tx); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "resource.allocation_reclaim", Target: "resource:" + resourceID,
		Outcome: "success", RequestID: requestID, Payload: map[string]any{"allocation_id": allocationID, "reason": reason}}); err != nil {
		return nil, err
	}
	return s.allocation(ctx, tx, allocationID)
}

// Retire ends a resource's lifecycle. Open allocations must be reclaimed first; retired
// resources are kept as records and can never be allocated again.
func (s *Service) Retire(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id, reason, requestID string) (*Resource, error) {
	if err := s.finalize(ctx, tx); err != nil {
		return nil, err
	}
	var status string
	if err := tx.QueryRow(ctx, `SELECT status FROM resources WHERE id=$1 AND tenant_id=$2 FOR UPDATE`, id, tenantID).Scan(&status); err != nil {
		return nil, db.NotFound(err)
	}
	if status == "retired" {
		return nil, conflict("resource is already retired")
	}
	var open int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM resource_allocations WHERE resource_id=$1 AND status IN ('requested','active','reclaiming')`, id).Scan(&open); err != nil {
		return nil, err
	}
	if open > 0 {
		return nil, conflict("resource has %d open allocation(s); reclaim them first", open)
	}
	if strings.TrimSpace(reason) == "" {
		reason = "retired by " + actor
	}
	if _, err := tx.Exec(ctx, `UPDATE resources SET status='retired', retired_reason=$2, updated_at=now() WHERE id=$1`, id, reason); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "resource.retire", Target: "resource:" + id,
		Outcome: "success", RequestID: requestID, Payload: map[string]any{"reason": reason}}); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

// CheckBindings enforces allocations for environments (CAP-RPF-004, CAP-RPF-008): a connection
// onboarded as a resource may be bound only by an environment of a project holding an active,
// unexpired allocation for it. Connections that are not resources are unaffected.
func (s *Service) CheckBindings(ctx context.Context, tx pgx.Tx, projectID string, connectionIDs []string) error {
	for _, cid := range connectionIDs {
		var rid, name, status string
		err := tx.QueryRow(ctx, `SELECT id,name,status FROM resources WHERE connection_id=$1 AND status<>'retired'`, cid).Scan(&rid, &name, &status)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		if projectID == "" {
			return forbidden("connection is the managed resource %q; environments using it need a project with an approved allocation", name)
		}
		var ok bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM resource_allocations WHERE resource_id=$1 AND project_id=$2 AND status='active'
			AND (expires_at IS NULL OR expires_at > now()))`, rid, projectID).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return forbidden("project has no active allocation for resource %q; request one and have it approved", name)
		}
	}
	return nil
}
