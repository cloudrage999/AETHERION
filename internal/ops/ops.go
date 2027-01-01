// Package ops is AETHERION's operations module: a service catalog with a dependency map,
// native on-call schedules and escalation policies, alert ingestion with deduplication and
// routing, incident management with a timeline, change correlation and evidence-ranked
// hypotheses, runbooks, postmortems with tracked actions, and SLO/SLA reporting
// (CAP-OBS-001/003/004/005/006/007/008/009/010/011/012/013/014).
//
// Everything here is deterministic and computed from recorded facts. Correlations and
// hypotheses carry a confidence and the evidence behind them; they are never stated as a
// root cause. Paging is delivered as in-product notifications; no external pager is called.
package ops

import (
	"context"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/evidence"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
)

// Error is a typed failure with an HTTP-like status.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func bad(f string, a ...any) error      { return &Error{400, fmt.Sprintf(f, a...)} }
func conflict(f string, a ...any) error { return &Error{409, fmt.Sprintf(f, a...)} }
func forbidden(f string, a ...any) error {
	return &Error{403, fmt.Sprintf(f, a...)}
}

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)

// Service wires the operations module.
type Service struct {
	DB       *db.DB
	Evidence *evidence.Service
	Log      *slog.Logger
	Now      func() time.Time // test clock; nil means time.Now
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func kindOf(actor string) string {
	switch {
	case strings.HasPrefix(actor, "system"):
		return "system"
	case strings.HasPrefix(actor, "token:"):
		return "api_token"
	}
	return "user"
}

func record(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, action, target string, payload map[string]any) error {
	_, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: kindOf(actor), Action: action,
		Target: target, Outcome: "success", Payload: payload})
	return err
}

// ---- services (catalog) and dependency map (CAP-OBS-003) ----

// OpsService is an operated service: the unit incidents, SLOs and SLAs attach to.
type OpsService struct {
	ID                 string    `json:"id"`
	Name               string    `json:"name"`
	Title              string    `json:"title"`
	Tier               int       `json:"tier"`
	Team               string    `json:"team"`
	OwnerID            *string   `json:"owner_id,omitempty"`
	EntityID           *string   `json:"entity_id,omitempty"`
	Entity             *string   `json:"entity,omitempty"`
	EscalationPolicyID *string   `json:"escalation_policy_id,omitempty"`
	SLATarget          *float64  `json:"sla_target,omitempty"`
	DependsOn          []Dep     `json:"depends_on"`
	CreatedBy          string    `json:"created_by"`
	CreatedAt          time.Time `json:"created_at"`
}

// Dep is a declared dependency of one service on another.
type Dep struct {
	ID          string `json:"id"`
	DependsOnID string `json:"depends_on_id"`
	DependsOn   string `json:"depends_on"`
	Note        string `json:"note"`
}

// ServiceInput creates or patches a service. Nil pointers are unchanged on patch.
type ServiceInput struct {
	Name               string   `json:"name"`
	Title              *string  `json:"title"`
	Tier               *int     `json:"tier"`
	Team               *string  `json:"team"`
	OwnerID            *string  `json:"owner_id"`
	EntityID           *string  `json:"entity_id"`
	EscalationPolicyID *string  `json:"escalation_policy_id"`
	SLATarget          *float64 `json:"sla_target"`
}

func emptyToNil(p *string) *string {
	if p == nil || *p == "" {
		return nil
	}
	return p
}

func (s *Service) checkService(ctx context.Context, tx pgx.Tx, in *ServiceInput, sv *OpsService) error {
	if in.Title != nil {
		sv.Title = strings.TrimSpace(*in.Title)
	}
	if sv.Title == "" || len(sv.Title) > 200 {
		return bad("title is required (at most 200 characters)")
	}
	if in.Tier != nil {
		sv.Tier = *in.Tier
	}
	if sv.Tier < 1 || sv.Tier > 4 {
		return bad("tier must be 1-4")
	}
	if in.Team != nil {
		sv.Team = strings.TrimSpace(*in.Team)
	}
	if in.OwnerID != nil {
		sv.OwnerID = emptyToNil(in.OwnerID)
		if sv.OwnerID != nil {
			var ok bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM memberships WHERE user_id::text=$1)`, *sv.OwnerID).Scan(&ok); err != nil || !ok {
				return bad("owner must be a member of the organization")
			}
		}
	}
	if in.EntityID != nil {
		sv.EntityID = emptyToNil(in.EntityID)
		if sv.EntityID != nil {
			var ok bool
			if !ids.Valid(*sv.EntityID) {
				return bad("entity_id is not a valid id")
			}
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM entities WHERE id=$1)`, *sv.EntityID).Scan(&ok); err != nil || !ok {
				return bad("entity not found in inventory")
			}
		}
	}
	if in.EscalationPolicyID != nil {
		sv.EscalationPolicyID = emptyToNil(in.EscalationPolicyID)
		if sv.EscalationPolicyID != nil {
			if _, err := s.GetPolicy(ctx, tx, *sv.EscalationPolicyID); err != nil {
				return bad("escalation policy not found")
			}
		}
	}
	if in.SLATarget != nil {
		if *in.SLATarget <= 0 || *in.SLATarget >= 100 {
			if *in.SLATarget != 0 {
				return bad("sla_target must be a percentage between 0 and 100 (exclusive), or 0 to clear")
			}
			sv.SLATarget = nil
		} else {
			sv.SLATarget = in.SLATarget
		}
	}
	return nil
}

// CreateService registers an operated service.
func (s *Service) CreateService(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in ServiceInput) (*OpsService, error) {
	if !nameRe.MatchString(in.Name) {
		return nil, bad("name must be 2-63 lowercase letters, digits or dashes")
	}
	sv := &OpsService{Name: in.Name, Tier: 3}
	if in.Title == nil {
		in.Title = &in.Name
	}
	if err := s.checkService(ctx, tx, &in, sv); err != nil {
		return nil, err
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO ops_services(id,tenant_id,cell_id,name,title,tier,team,owner_id,entity_id,escalation_policy_id,sla_target,created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`, id, tenantID, cellID, sv.Name, sv.Title, sv.Tier, sv.Team, sv.OwnerID, sv.EntityID,
		sv.EscalationPolicyID, sv.SLATarget, actor); err != nil {
		if db.IsUniqueViolation(err) {
			return nil, conflict("a service named %s already exists", sv.Name)
		}
		return nil, err
	}
	if err := record(ctx, tx, tenantID, cellID, actor, "ops_service.created", "ops_service:"+id, map[string]any{"name": sv.Name, "tier": sv.Tier}); err != nil {
		return nil, err
	}
	return s.GetService(ctx, tx, id)
}

// UpdateService patches a service.
func (s *Service) UpdateService(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string, in ServiceInput) (*OpsService, error) {
	sv, err := s.GetService(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if in.Name != "" && in.Name != sv.Name {
		return nil, bad("name cannot change")
	}
	if err := s.checkService(ctx, tx, &in, sv); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE ops_services SET title=$2,tier=$3,team=$4,owner_id=$5,entity_id=$6,escalation_policy_id=$7,sla_target=$8 WHERE id=$1`,
		id, sv.Title, sv.Tier, sv.Team, sv.OwnerID, sv.EntityID, sv.EscalationPolicyID, sv.SLATarget); err != nil {
		return nil, err
	}
	if err := record(ctx, tx, tenantID, cellID, actor, "ops_service.updated", "ops_service:"+id, map[string]any{"tier": sv.Tier}); err != nil {
		return nil, err
	}
	return s.GetService(ctx, tx, id)
}

const serviceCols = `s.id,s.name,s.title,s.tier,s.team,s.owner_id::text,s.entity_id::text,e.name,s.escalation_policy_id::text,s.sla_target::float8,s.created_by,s.created_at`

func scanService(r pgx.Row) (*OpsService, error) {
	sv := &OpsService{DependsOn: []Dep{}}
	err := r.Scan(&sv.ID, &sv.Name, &sv.Title, &sv.Tier, &sv.Team, &sv.OwnerID, &sv.EntityID, &sv.Entity, &sv.EscalationPolicyID, &sv.SLATarget, &sv.CreatedBy, &sv.CreatedAt)
	return sv, err
}

// GetService loads a service with its declared dependencies.
func (s *Service) GetService(ctx context.Context, tx pgx.Tx, id string) (*OpsService, error) {
	if !ids.Valid(id) {
		return nil, db.ErrNotFound
	}
	sv, err := scanService(tx.QueryRow(ctx, `SELECT `+serviceCols+` FROM ops_services s LEFT JOIN entities e ON e.id=s.entity_id WHERE s.id=$1`, id))
	if err != nil {
		return nil, db.NotFound(err)
	}
	rows, err := tx.Query(ctx, `SELECT d.id,d.depends_on_id,t.name,d.note FROM ops_service_deps d JOIN ops_services t ON t.id=d.depends_on_id
		WHERE d.service_id=$1 ORDER BY t.name`, id)
	if err != nil {
		return nil, err
	}
	sv.DependsOn, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Dep, error) {
		var d Dep
		return d, r.Scan(&d.ID, &d.DependsOnID, &d.DependsOn, &d.Note)
	})
	if sv.DependsOn == nil {
		sv.DependsOn = []Dep{}
	}
	return sv, err
}

// Services lists all services.
func (s *Service) Services(ctx context.Context, tx pgx.Tx) ([]OpsService, error) {
	rows, err := tx.Query(ctx, `SELECT `+serviceCols+` FROM ops_services s LEFT JOIN entities e ON e.id=s.entity_id ORDER BY s.tier, s.name`)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (OpsService, error) { sv, err := scanService(r); return *sv, err })
	if err != nil {
		return nil, err
	}
	deps, err := tx.Query(ctx, `SELECT d.service_id::text,d.id,d.depends_on_id,t.name,d.note FROM ops_service_deps d JOIN ops_services t ON t.id=d.depends_on_id ORDER BY t.name`)
	if err != nil {
		return nil, err
	}
	by := map[string][]Dep{}
	for deps.Next() {
		var sid string
		var d Dep
		if err := deps.Scan(&sid, &d.ID, &d.DependsOnID, &d.DependsOn, &d.Note); err != nil {
			deps.Close()
			return nil, err
		}
		by[sid] = append(by[sid], d)
	}
	deps.Close()
	for i := range out {
		if d := by[out[i].ID]; d != nil {
			out[i].DependsOn = d
		}
	}
	return out, deps.Err()
}

// AddDependency declares that service depends on another; cycles are rejected so the map
// stays a DAG of declared intent (graph-derived edges may still form cycles and are labelled).
func (s *Service) AddDependency(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, serviceID, dependsOnID, note string) (*OpsService, error) {
	if _, err := s.GetService(ctx, tx, serviceID); err != nil {
		return nil, err
	}
	if _, err := s.GetService(ctx, tx, dependsOnID); err != nil {
		return nil, bad("depends_on_id is not a known service")
	}
	if serviceID == dependsOnID {
		return nil, bad("a service cannot depend on itself")
	}
	var cycle bool
	if err := tx.QueryRow(ctx, `WITH RECURSIVE down(id) AS (
		  SELECT $1::uuid UNION SELECT d.depends_on_id FROM ops_service_deps d JOIN down ON d.service_id=down.id)
		SELECT EXISTS(SELECT 1 FROM down WHERE id=$2::uuid)`, dependsOnID, serviceID).Scan(&cycle); err != nil {
		return nil, err
	}
	if cycle {
		return nil, conflict("dependency would create a cycle")
	}
	if _, err := tx.Exec(ctx, `INSERT INTO ops_service_deps(id,tenant_id,cell_id,service_id,depends_on_id,note,created_by) VALUES ($1,$2,$3,$4,$5,$6,$7)
		ON CONFLICT (service_id,depends_on_id) DO UPDATE SET note=EXCLUDED.note`, ids.New(), tenantID, cellID, serviceID, dependsOnID, note, actor); err != nil {
		return nil, err
	}
	if err := record(ctx, tx, tenantID, cellID, actor, "ops_service.dependency_added", "ops_service:"+serviceID, map[string]any{"depends_on": dependsOnID}); err != nil {
		return nil, err
	}
	return s.GetService(ctx, tx, serviceID)
}

// RemoveDependency deletes a declared dependency.
func (s *Service) RemoveDependency(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, serviceID, depID string) error {
	tag, err := tx.Exec(ctx, `DELETE FROM ops_service_deps WHERE id::text=$1 AND service_id::text=$2`, depID, serviceID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return db.ErrNotFound
	}
	return record(ctx, tx, tenantID, cellID, actor, "ops_service.dependency_removed", "ops_service:"+serviceID, map[string]any{"dependency_id": depID})
}

// MapEdge is one edge of the service dependency map.
type MapEdge struct {
	From       string  `json:"from"`
	To         string  `json:"to"`
	Kind       string  `json:"kind"` // declared | graph
	Confidence float64 `json:"confidence"`
	Via        string  `json:"via,omitempty"`
}

// ServiceMap is the dependency map with each service's current health.
type ServiceMap struct {
	Nodes       []ServiceHealth `json:"nodes"`
	Edges       []MapEdge       `json:"edges"`
	Assumptions []string        `json:"assumptions"`
}

// Map builds the service dependency map: declared edges plus edges derived from the
// inventory graph when one service's entity transitively depends on another's
// (depends_on relationships, confidence multiplied along the path, depth <= 6).
func (s *Service) Map(ctx context.Context, tx pgx.Tx) (*ServiceMap, error) {
	health, err := s.Health(ctx, tx)
	if err != nil {
		return nil, err
	}
	m := &ServiceMap{Nodes: health, Edges: []MapEdge{}, Assumptions: []string{
		"Declared edges are what service owners recorded.",
		"Graph edges follow inventory depends_on relationships between the services' linked entities; confidence is the product along the best path.",
	}}
	rows, err := tx.Query(ctx, `SELECT service_id::text, depends_on_id::text FROM ops_service_deps`)
	if err != nil {
		return nil, err
	}
	declared := map[[2]string]bool{}
	for rows.Next() {
		var a, b string
		if err := rows.Scan(&a, &b); err != nil {
			rows.Close()
			return nil, err
		}
		declared[[2]string{a, b}] = true
		m.Edges = append(m.Edges, MapEdge{From: a, To: b, Kind: "declared", Confidence: 1})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = tx.Query(ctx, `
		WITH RECURSIVE walk(origin, id, depth, conf, path) AS (
		  SELECT s.id, s.entity_id, 0, 1.0::double precision, ARRAY[s.entity_id] FROM ops_services s WHERE s.entity_id IS NOT NULL
		  UNION ALL
		  SELECT w.origin, r.dst_id, w.depth+1, w.conf*r.confidence, w.path || r.dst_id
		  FROM walk w JOIN relationships r ON r.src_id=w.id AND r.type='depends_on' AND r.valid_to IS NULL
		  WHERE w.depth < 6 AND NOT r.dst_id = ANY(w.path))
		SELECT w.origin::text, t.id::text, max(w.conf), min(w.depth)
		FROM walk w JOIN ops_services t ON t.entity_id=w.id
		WHERE w.depth > 0 AND t.id <> w.origin GROUP BY 1,2`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var e MapEdge
		var depth int
		if err := rows.Scan(&e.From, &e.To, &e.Confidence, &depth); err != nil {
			rows.Close()
			return nil, err
		}
		if declared[[2]string{e.From, e.To}] {
			continue
		}
		e.Kind, e.Via = "graph", fmt.Sprintf("inventory depends_on path of %d hop(s)", depth)
		m.Edges = append(m.Edges, e)
	}
	rows.Close()
	return m, rows.Err()
}

// upstream returns services that serviceID depends on (declared or graph-derived), with confidence.
func (s *Service) upstream(ctx context.Context, tx pgx.Tx, serviceID string) (map[string]float64, error) {
	m, err := s.Map(ctx, tx)
	if err != nil {
		return nil, err
	}
	out := map[string]float64{}
	frontier := map[string]float64{serviceID: 1}
	for depth := 0; depth < 6 && len(frontier) > 0; depth++ {
		next := map[string]float64{}
		for from, c := range frontier {
			for _, e := range m.Edges {
				if e.From == from && e.To != serviceID {
					v := c * e.Confidence
					if v > out[e.To] {
						out[e.To] = v
						next[e.To] = v
					}
				}
			}
		}
		frontier = next
	}
	return out, nil
}
