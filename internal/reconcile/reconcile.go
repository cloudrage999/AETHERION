// Package reconcile turns drift between desired and observed state into remediation
// proposals and, on request, into ordinary change requests (CAP-RES-011, CAP-NEX-002).
// It never acts on its own: every remediation goes through the change pipeline, so
// policy, approval, execution and verification apply unchanged.
package reconcile

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/change"
	"github.com/aetherion/aetherion/internal/inventory"
)

// Proposal is a remediation for one drifted entity.
type Proposal struct {
	EntityID     string                 `json:"entity_id"`
	Name         string                 `json:"name"`
	Type         string                 `json:"type"`
	Fields       []inventory.DriftField `json:"fields"`
	Automatable  bool                   `json:"automatable"`
	ConnectionID string                 `json:"connection_id,omitempty"`
	Operation    string                 `json:"operation,omitempty"`
	Params       map[string]any         `json:"params,omitempty"`
	Destructive  bool                   `json:"destructive"`
	Reason       string                 `json:"reason"`
}

// Error is a typed failure with an HTTP-like code.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

// pgRef parses pg://host:port/db/<db>/schema/<schema>[/rel/<name>].
func pgRef(ref string) (db, schema, rel string, ok bool) {
	i := strings.Index(ref, "/db/")
	if !strings.HasPrefix(ref, "pg://") || i < 0 {
		return "", "", "", false
	}
	parts := strings.Split(ref[i+1:], "/")
	if len(parts) < 4 || parts[0] != "db" || parts[2] != "schema" {
		return "", "", "", false
	}
	db, schema = parts[1], parts[3]
	if len(parts) >= 6 && parts[4] == "rel" {
		rel = parts[5]
	}
	return db, schema, rel, true
}

func lifecycleField(fields []inventory.DriftField) (desired, observed string, ok bool) {
	for _, f := range fields {
		if f.Key == "lifecycle_state" {
			d, _ := f.Desired.(string)
			o, _ := f.Observed.(string)
			return d, o, true
		}
	}
	return "", "", false
}

// Propose derives a remediation for a drift item. Only lifecycle drift of PostgreSQL
// schemas and tables is automatable today; everything else is reported as manual.
func Propose(d inventory.DriftItem, connectionID string) Proposal {
	p := Proposal{EntityID: d.EntityID, Name: d.Name, Type: d.Type, Fields: d.Fields, ConnectionID: connectionID}
	want, have, ok := lifecycleField(d.Fields)
	if !ok {
		p.Reason = "only lifecycle_state drift has an automated remediation; reconcile the other fields manually or update desired state"
		return p
	}
	if connectionID == "" {
		p.Reason = "the entity is not linked to a connection"
		return p
	}
	db, schema, rel, ok := pgRef(d.ProviderRef)
	if (d.Provider != "postgresql" && d.Provider != "postgres") || !ok {
		p.Reason = fmt.Sprintf("no remediation is defined for %s", d.Type)
		return p
	}
	exists := have != "missing"
	switch {
	case d.Type == "postgres.schema" && want == "active" && !exists:
		p.Operation, p.Params = "postgres.create_schema", map[string]any{"database": db, "schema": schema}
	case d.Type == "postgres.schema" && want == "missing" && exists:
		p.Operation, p.Params, p.Destructive = "postgres.drop_schema", map[string]any{"database": db, "schema": schema}, true
	case d.Type == "postgres.table" && want == "missing" && exists && rel != "":
		p.Operation, p.Params, p.Destructive = "postgres.drop_table", map[string]any{"database": db, "schema": schema, "table": rel}, true
	default:
		p.Reason = fmt.Sprintf("no remediation for %s from %q to %q", d.Type, have, want)
		return p
	}
	p.Automatable = true
	p.Reason = fmt.Sprintf("desired lifecycle %q, observed %q", want, have)
	return p
}

// Proposals lists a remediation proposal for every drifted entity.
func Proposals(ctx context.Context, tx pgx.Tx) ([]Proposal, error) {
	drift, err := inventory.Drift(ctx, tx)
	if err != nil {
		return nil, err
	}
	out := make([]Proposal, 0, len(drift))
	for _, d := range drift {
		conn, err := connectionOf(ctx, tx, d.EntityID)
		if err != nil {
			return nil, err
		}
		out = append(out, Propose(d, conn))
	}
	return out, nil
}

func connectionOf(ctx context.Context, tx pgx.Tx, id string) (string, error) {
	var c *string
	if err := tx.QueryRow(ctx, `SELECT connection_id FROM entities WHERE id=$1`, id).Scan(&c); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", &Error{404, "entity not found"}
		}
		return "", err
	}
	if c == nil {
		return "", nil
	}
	return *c, nil
}

// Service creates remediation changes.
type Service struct {
	Changes *change.Service
}

// Remediate opens a change request that brings one entity back to its desired state.
// Repeated calls for the same observation return the same change.
func (s *Service) Remediate(ctx context.Context, tx pgx.Tx, tenantID, cellID, userID, actor, entityID, environment, requestID string) (*change.Change, *Proposal, error) {
	drift, err := inventory.Drift(ctx, tx)
	if err != nil {
		return nil, nil, err
	}
	var item *inventory.DriftItem
	for i := range drift {
		if drift[i].EntityID == entityID {
			item = &drift[i]
		}
	}
	if item == nil {
		if _, err := connectionOf(ctx, tx, entityID); err != nil {
			return nil, nil, err
		}
		return nil, nil, &Error{409, "entity has no drift to remediate"}
	}
	conn, err := connectionOf(ctx, tx, entityID)
	if err != nil {
		return nil, nil, err
	}
	p := Propose(*item, conn)
	if !p.Automatable {
		return nil, &p, &Error{422, p.Reason}
	}
	if environment == "" {
		environment = "development"
	}
	var hash string
	if err := tx.QueryRow(ctx, `SELECT state_hash FROM entities WHERE id=$1`, entityID).Scan(&hash); err != nil {
		return nil, nil, err
	}
	c, _, err := s.Changes.Create(ctx, tx, tenantID, cellID, userID, actor, change.Request{
		ConnectionID:   conn,
		Operation:      p.Operation,
		Params:         p.Params,
		Environment:    environment,
		Title:          fmt.Sprintf("Remediate drift on %s %s", item.Type, item.Name),
		IdempotencyKey: fmt.Sprintf("drift:%s:%s:%s", entityID, p.Operation, hash),
		Origin:         "drift_remediation",
	}, requestID)
	if err != nil {
		return nil, &p, err
	}
	return c, &p, nil
}
