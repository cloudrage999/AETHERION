package inventory

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/events"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
)

// Classifications, least to most sensitive (CAP-RES-008, CAP-SEC-029).
var Classifications = []string{"public", "internal", "confidential", "restricted"}

// ManagementModes separate how a resource is managed from who owns it (CAP-RES-002).
var ManagementModes = []string{"managed", "observed", "external", "imported", "retired"}

// NormalizeClass maps provider classifications onto the platform scale.
func NormalizeClass(c string) string {
	switch c = strings.ToLower(strings.TrimSpace(c)); {
	case slices.Contains(Classifications, c):
		return c
	case c == "sensitive" || c == "secret" || c == "pii":
		return "confidential"
	default:
		return "internal"
	}
}

// Error is a validation or state error from governance operations.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func bad(f string, a ...any) error { return &Error{400, fmt.Sprintf(f, a...)} }

// Location records where a resource lives and which jurisdiction its data falls under (CAP-RES-009).
type Location struct {
	Region    string `json:"region"`
	Zone      string `json:"zone"`
	Residency string `json:"residency"`
}

// Governance is what people (not discovery) say about an entity.
type Governance struct {
	OwnerRef       string     `json:"owner_ref"`
	ManagementMode string     `json:"management_mode"`
	Classification string     `json:"classification"`
	ClassSource    string     `json:"classification_source"`
	Location       Location   `json:"location"`
	GovernedAt     *time.Time `json:"governed_at,omitempty"`
	GovernedBy     *string    `json:"governed_by,omitempty"`
}

// Patch updates governance fields; nil fields are left unchanged. DesiredState set to JSON null clears it.
type Patch struct {
	OwnerRef       *string         `json:"owner_ref,omitempty"`
	ManagementMode *string         `json:"management_mode,omitempty"`
	Classification *string         `json:"classification,omitempty"`
	ProjectID      *string         `json:"project_id,omitempty"`
	Location       *Location       `json:"location,omitempty"`
	DesiredState   json.RawMessage `json:"desired_state,omitempty"`
}

var locRe = regexp.MustCompile(`^[A-Za-z0-9 ._:/-]{0,64}$`)

// GetGovernance returns the governance record of an entity.
func GetGovernance(ctx context.Context, tx pgx.Tx, id string) (*Governance, error) {
	g := &Governance{}
	err := tx.QueryRow(ctx, `SELECT owner_ref,management_mode,classification,classification_source,region,zone,residency,governed_at,governed_by
		FROM entities WHERE id=$1`, id).Scan(&g.OwnerRef, &g.ManagementMode, &g.Classification, &g.ClassSource, &g.Location.Region, &g.Location.Zone,
		&g.Location.Residency, &g.GovernedAt, &g.GovernedBy)
	return g, db.NotFound(err)
}

// Govern applies a patch, audits it and publishes an event. Governed classification is kept
// across later discoveries; observed state is never edited by people.
func Govern(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string, p Patch, requestID string) (*Governance, error) {
	if _, err := GetGovernance(ctx, tx, id); err != nil {
		return nil, err
	}
	sets := []string{}
	args := []any{id}
	add := func(col string, v any) {
		args = append(args, v)
		sets = append(sets, fmt.Sprintf("%s=$%d", col, len(args)))
	}
	changed := map[string]any{}
	if p.OwnerRef != nil {
		if len(*p.OwnerRef) > 200 {
			return nil, bad("owner_ref too long")
		}
		add("owner_ref", *p.OwnerRef)
		changed["owner_ref"] = *p.OwnerRef
	}
	if p.ManagementMode != nil {
		if !slices.Contains(ManagementModes, *p.ManagementMode) {
			return nil, bad("management_mode must be one of %s", strings.Join(ManagementModes, ", "))
		}
		add("management_mode", *p.ManagementMode)
		changed["management_mode"] = *p.ManagementMode
	}
	if p.Classification != nil {
		c := *p.Classification
		if c == "" {
			sets = append(sets, "classification_source='observed'")
			changed["classification"] = "observed"
		} else {
			if !slices.Contains(Classifications, c) {
				return nil, bad("classification must be one of %s (or empty to follow discovery)", strings.Join(Classifications, ", "))
			}
			add("classification", c)
			sets = append(sets, "classification_source='governed'")
			changed["classification"] = c
		}
	}
	if p.ProjectID != nil {
		if *p.ProjectID == "" {
			sets = append(sets, "project_id=NULL")
		} else {
			if !ids.Valid(*p.ProjectID) {
				return nil, bad("invalid project_id")
			}
			add("project_id", *p.ProjectID)
		}
		changed["project_id"] = *p.ProjectID
	}
	if p.Location != nil {
		for _, v := range []string{p.Location.Region, p.Location.Zone, p.Location.Residency} {
			if !locRe.MatchString(v) {
				return nil, bad("location values may contain letters, digits, spaces and . _ : / - (max 64)")
			}
		}
		add("region", p.Location.Region)
		add("zone", p.Location.Zone)
		add("residency", p.Location.Residency)
		changed["location"] = p.Location
	}
	if len(p.DesiredState) > 0 {
		if string(p.DesiredState) == "null" {
			sets = append(sets, "desired_state=NULL")
			changed["desired_state"] = nil
		} else {
			var m map[string]any
			if err := json.Unmarshal(p.DesiredState, &m); err != nil || len(p.DesiredState) > 16<<10 {
				return nil, bad("desired_state must be a JSON object (max 16 KiB)")
			}
			if lc, ok := m["lifecycle_state"]; ok && lc != "active" && lc != "missing" {
				return nil, bad("desired lifecycle_state must be active or missing")
			}
			add("desired_state", m)
			changed["desired_state"] = m
		}
	}
	if len(sets) == 0 {
		return nil, bad("nothing to change")
	}
	add("governed_by", actor)
	sets = append(sets, "governed_at=now()")
	if _, err := tx.Exec(ctx, `UPDATE entities SET `+strings.Join(sets, ", ")+` WHERE id=$1`, args...); err != nil {
		if db.IsForeignKeyViolation(err) {
			return nil, bad("project not found")
		}
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "entity.govern", Target: "entity:" + id,
		Outcome: "success", RequestID: requestID, Payload: changed}); err != nil {
		return nil, err
	}
	if _, err := events.Publish(ctx, tx, tenantID, cellID, "entity.governed", requestID, "", map[string]any{"entity_id": id}); err != nil {
		return nil, err
	}
	return GetGovernance(ctx, tx, id)
}

// DriftField is one difference between desired and observed state.
type DriftField struct {
	Key      string `json:"key"`
	Desired  any    `json:"desired"`
	Observed any    `json:"observed"`
}

// DriftItem is an entity whose observed state differs from its desired state (CAP-RES-011).
type DriftItem struct {
	EntityID    string       `json:"entity_id"`
	Name        string       `json:"name"`
	Type        string       `json:"type"`
	Provider    string       `json:"provider"`
	ProviderRef string       `json:"provider_ref"`
	LastSeen    time.Time    `json:"last_seen"`
	Fields      []DriftField `json:"fields"`
}

// observedValue looks a key up in observed state, then attrs, then the lifecycle.
func observedValue(key string, lifecycle string, observed, attrs map[string]any) any {
	if key == "lifecycle_state" {
		return lifecycle
	}
	if v, ok := observed[key]; ok {
		return v
	}
	return attrs[key]
}

func same(a, b any) bool {
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	return string(ja) == string(jb) || reflect.DeepEqual(a, b)
}

// Diff compares desired against observed for one entity.
func Diff(desired map[string]any, lifecycle string, observed, attrs map[string]any) []DriftField {
	keys := make([]string, 0, len(desired))
	for k := range desired {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []DriftField
	for _, k := range keys {
		o := observedValue(k, lifecycle, observed, attrs)
		if !same(desired[k], o) {
			out = append(out, DriftField{Key: k, Desired: desired[k], Observed: o})
		}
	}
	return out
}

// Drift lists entities with a desired state that observation contradicts.
func Drift(ctx context.Context, tx pgx.Tx) ([]DriftItem, error) {
	rows, err := tx.Query(ctx, `SELECT id,name,type,provider,provider_ref,last_seen,desired_state,lifecycle_state,observed_state,attrs
		FROM entities WHERE desired_state IS NOT NULL ORDER BY type,name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DriftItem{}
	for rows.Next() {
		var d DriftItem
		var desired, observed, attrs map[string]any
		var lc string
		if err := rows.Scan(&d.EntityID, &d.Name, &d.Type, &d.Provider, &d.ProviderRef, &d.LastSeen, &desired, &lc, &observed, &attrs); err != nil {
			return nil, err
		}
		if d.Fields = Diff(desired, lc, observed, attrs); len(d.Fields) > 0 {
			out = append(out, d)
		}
	}
	return out, rows.Err()
}

// RetentionPolicy keeps observation history of entities with a classification for HistoryDays (CAP-SEC-029).
type RetentionPolicy struct {
	ID             string     `json:"id"`
	Classification string     `json:"classification"`
	HistoryDays    int        `json:"history_days"`
	Description    string     `json:"description"`
	LastAppliedAt  *time.Time `json:"last_applied_at,omitempty"`
	LastPruned     int        `json:"last_pruned"`
}

// SetRetention creates or replaces the policy for a classification.
func SetRetention(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, p RetentionPolicy, requestID string) (*RetentionPolicy, error) {
	if !slices.Contains(Classifications, p.Classification) {
		return nil, bad("classification must be one of %s", strings.Join(Classifications, ", "))
	}
	if p.HistoryDays < 1 || p.HistoryDays > 3650 {
		return nil, bad("history_days must be between 1 and 3650")
	}
	if len(p.Description) > 500 {
		return nil, bad("description too long")
	}
	if err := tx.QueryRow(ctx, `INSERT INTO retention_policies(id,tenant_id,cell_id,classification,history_days,description) VALUES ($1,$2,$3,$4,$5,$6)
		ON CONFLICT (tenant_id,classification) DO UPDATE SET history_days=EXCLUDED.history_days, description=EXCLUDED.description RETURNING id`,
		ids.New(), tenantID, cellID, p.Classification, p.HistoryDays, p.Description).Scan(&p.ID); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "retention.set", Target: "retention:" + p.Classification,
		Outcome: "success", RequestID: requestID, Payload: map[string]any{"history_days": p.HistoryDays}}); err != nil {
		return nil, err
	}
	return &p, nil
}

// RetentionPolicies lists policies.
func RetentionPolicies(ctx context.Context, tx pgx.Tx) ([]RetentionPolicy, error) {
	rows, err := tx.Query(ctx, `SELECT id,classification,history_days,description,last_applied_at,last_pruned FROM retention_policies
		ORDER BY array_position(ARRAY['public','internal','confidential','restricted'], classification)`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (RetentionPolicy, error) {
		var p RetentionPolicy
		return p, r.Scan(&p.ID, &p.Classification, &p.HistoryDays, &p.Description, &p.LastAppliedAt, &p.LastPruned)
	})
}

// ApplyRetention removes closed history versions older than each policy allows. The current
// version of every entity is always kept, so the graph and as-of queries stay consistent for the
// retained window.
func ApplyRetention(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, requestID string) (map[string]int, error) {
	pols, err := RetentionPolicies(ctx, tx)
	if err != nil {
		return nil, err
	}
	out := map[string]int{}
	for _, p := range pols {
		tag, err := tx.Exec(ctx, `DELETE FROM entity_history h USING entities e WHERE e.id=h.entity_id AND e.classification=$1
			AND h.valid_to IS NOT NULL AND h.valid_to < now() - make_interval(days => $2)`, p.Classification, p.HistoryDays)
		if err != nil {
			return nil, err
		}
		n := int(tag.RowsAffected())
		out[p.Classification] = n
		if _, err := tx.Exec(ctx, `UPDATE retention_policies SET last_applied_at=now(), last_pruned=$2 WHERE id=$1`, p.ID, n); err != nil {
			return nil, err
		}
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "retention.apply", Target: "retention",
		Outcome: "success", RequestID: requestID, Payload: map[string]any{"pruned": out}}); err != nil {
		return nil, err
	}
	return out, nil
}
