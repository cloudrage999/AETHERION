package resource

// Investor and resource-provider workspace (CAP-UXW-003): for each owning party, the resources
// it contributes (catalog), their capacity and how much of it is allocated, the allocations,
// the commitments made around them and how far those are met, utilization from recorded
// changes and costs, and the ownership record (rights and who onboarded what, when).
//
// Commitments are records, not contracts the platform enforces: a capacity commitment
// promises a number of concurrent allocations for a period and is compared with the active
// allocations; a spend commitment promises an amount for a period and is compared with the
// actual cost records of the resource's connection in that period.

import (
	"context"
	"math"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/platform/ids"
)

// CommitmentInput records a commitment.
type CommitmentInput struct {
	ResourceID string  `json:"resource_id"`
	Party      string  `json:"party"`               // who committed (the owner, or a consuming party)
	Kind       string  `json:"kind"`                // capacity | spend
	Quantity   int     `json:"quantity,omitempty"`  // capacity: concurrent allocations
	Amount     float64 `json:"amount,omitempty"`    // spend
	Currency   string  `json:"currency,omitempty"`  // spend
	StartsOn   string  `json:"starts_on"`           // YYYY-MM-DD
	EndsOn     string  `json:"ends_on"`             // YYYY-MM-DD, inclusive
	Reference  string  `json:"reference,omitempty"` // contract or order reference
	Note       string  `json:"note,omitempty"`
}

// Commitment is a recorded commitment with how far it is met.
type Commitment struct {
	ID           string    `json:"id"`
	ResourceID   string    `json:"resource_id"`
	ResourceName string    `json:"resource_name"`
	Party        string    `json:"party"`
	Kind         string    `json:"kind"`
	Quantity     *int      `json:"quantity,omitempty"`
	Amount       *float64  `json:"amount,omitempty"`
	Currency     *string   `json:"currency,omitempty"`
	StartsOn     string    `json:"starts_on"`
	EndsOn       string    `json:"ends_on"`
	Reference    string    `json:"reference,omitempty"`
	Note         string    `json:"note,omitempty"`
	State        string    `json:"state"` // upcoming | active | expired
	Actual       float64   `json:"actual"`
	Progress     *float64  `json:"progress,omitempty"` // actual / committed, 0..n
	Basis        string    `json:"basis"`
	CreatedBy    string    `json:"created_by"`
	CreatedAt    time.Time `json:"created_at"`
}

func day(s string) (time.Time, bool) {
	t, err := time.Parse("2006-01-02", s)
	return t, err == nil
}

// AddCommitment records a commitment on a resource.
func (s *Service) AddCommitment(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in CommitmentInput) (*Commitment, error) {
	r, err := s.Get(ctx, tx, in.ResourceID)
	if err != nil {
		return nil, err
	}
	in.Party = strings.TrimSpace(in.Party)
	if in.Party == "" || len(in.Party) > 200 || len(in.Reference) > 200 || len(in.Note) > 2000 {
		return nil, invalid("party is required (at most 200 characters); reference at most 200, note at most 2000")
	}
	from, ok1 := day(in.StartsOn)
	to, ok2 := day(in.EndsOn)
	if !ok1 || !ok2 || to.Before(from) || to.Sub(from) > 10*366*24*time.Hour {
		return nil, invalid("starts_on and ends_on are dates (YYYY-MM-DD), ends_on not before starts_on, at most ten years apart")
	}
	var qty *int
	var amt *float64
	var cur *string
	switch in.Kind {
	case "capacity":
		if in.Quantity < 1 || in.Amount != 0 || in.Currency != "" {
			return nil, invalid("a capacity commitment has a quantity of at least 1 and no amount")
		}
		if r.MaxAllocations != nil && in.Quantity > *r.MaxAllocations {
			return nil, invalid("the resource allows at most %d allocations; a capacity commitment of %d cannot be met", *r.MaxAllocations, in.Quantity)
		}
		qty = &in.Quantity
	case "spend":
		c := strings.ToUpper(in.Currency)
		if in.Amount <= 0 || len(c) != 3 || in.Quantity != 0 {
			return nil, invalid("a spend commitment has a positive amount and a three-letter currency")
		}
		amt, cur = &in.Amount, &c
	default:
		return nil, invalid("kind is capacity or spend")
	}
	if r.Status == "retired" {
		return nil, conflict("resource is retired")
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO resource_commitments (id,tenant_id,cell_id,resource_id,party,kind,quantity,amount,currency,starts_on,ends_on,reference,note,created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`, id, tenantID, cellID, r.ID, in.Party, in.Kind, qty, amt, cur, from, to, in.Reference, in.Note, actor); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "resource.commitment_recorded", Target: "resource:" + r.ID,
		Payload: map[string]any{"commitment_id": id, "party": in.Party, "kind": in.Kind, "quantity": qty, "amount": amt, "currency": cur, "starts_on": in.StartsOn, "ends_on": in.EndsOn}}); err != nil {
		return nil, err
	}
	cs, err := s.Commitments(ctx, tx, "c.id=$1", id)
	if err != nil || len(cs) == 0 {
		return nil, err
	}
	return &cs[0], nil
}

// Commitments lists commitments matching where (with its arguments) and measures each.
func (s *Service) Commitments(ctx context.Context, tx pgx.Tx, where string, args ...any) ([]Commitment, error) {
	if where == "" {
		where = "true"
	}
	rows, err := tx.Query(ctx, `SELECT c.id::text,c.resource_id::text,r.name,c.party,c.kind,c.quantity,c.amount::float8,c.currency,c.starts_on::text,c.ends_on::text,
		c.reference,c.note,c.created_by,c.created_at,r.connection_id::text FROM resource_commitments c JOIN resources r ON r.id=c.resource_id WHERE `+where+` ORDER BY c.starts_on, c.created_at`, args...)
	if err != nil {
		return nil, err
	}
	type row struct {
		Commitment
		conn string
	}
	rs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (row, error) {
		var x row
		err := r.Scan(&x.ID, &x.ResourceID, &x.ResourceName, &x.Party, &x.Kind, &x.Quantity, &x.Amount, &x.Currency, &x.StartsOn, &x.EndsOn,
			&x.Reference, &x.Note, &x.CreatedBy, &x.CreatedAt, &x.conn)
		return x, err
	})
	if err != nil {
		return nil, err
	}
	today := time.Now().UTC().Format("2006-01-02")
	out := make([]Commitment, 0, len(rs))
	for _, r := range rs {
		c := r.Commitment
		switch {
		case today < c.StartsOn:
			c.State = "upcoming"
		case today > c.EndsOn:
			c.State = "expired"
		default:
			c.State = "active"
		}
		switch c.Kind {
		case "capacity":
			var n int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM resource_allocations WHERE resource_id=$1 AND status='active' AND (expires_at IS NULL OR expires_at > now())`, c.ResourceID).Scan(&n); err != nil {
				return nil, err
			}
			c.Actual, c.Basis = float64(n), "active allocations now"
			if c.Quantity != nil {
				p := float64(n) / float64(*c.Quantity)
				c.Progress = &p
			}
		case "spend":
			var sum float64
			if err := tx.QueryRow(ctx, `SELECT COALESCE(sum(amount),0)::float8 FROM cost_records WHERE connection_id=$1 AND kind='actual' AND currency=$2
				AND period_start >= $3::date AND period_end <= ($4::date + 1)`, r.conn, c.Currency, c.StartsOn, c.EndsOn).Scan(&sum); err != nil {
				return nil, err
			}
			c.Actual, c.Basis = math.Round(sum*100)/100, "actual cost records of the resource's connection within the period"
			if c.Amount != nil {
				p := sum / *c.Amount
				c.Progress = &p
			}
		}
		out = append(out, c)
	}
	return out, nil
}

// OwnershipEvent is one entry of a resource's ownership record.
type OwnershipEvent struct {
	At     time.Time `json:"at"`
	Actor  string    `json:"actor"`
	Action string    `json:"action"`
	Detail string    `json:"detail,omitempty"`
}

// ProviderResource is one resource in the workspace.
type ProviderResource struct {
	Resource
	Capacity    *int               `json:"capacity,omitempty"`
	Utilization *float64           `json:"utilization,omitempty"` // active / capacity
	Cost30d     map[string]float64 `json:"actual_cost_30d"`
	Commitments []Commitment       `json:"commitments"`
	Ownership   []OwnershipEvent   `json:"ownership_record"`
}

// Party groups what one owner contributes.
type Party struct {
	Party       string             `json:"party"`
	Resources   []ProviderResource `json:"resources"`
	Active      int                `json:"active_allocations"`
	Pending     int                `json:"pending_allocations"`
	Capacity    int                `json:"capacity"` // sum of bounded capacities
	Unbounded   int                `json:"unbounded_resources"`
	Commitments int                `json:"commitments"`
	AtRisk      int                `json:"commitments_at_risk"` // active capacity commitments not met now
}

// Workspace is the provider and investor view.
type Workspace struct {
	Parties     []Party   `json:"parties"`
	GeneratedAt time.Time `json:"generated_at"`
	Notes       []string  `json:"notes"`
}

// ProviderWorkspace assembles the workspace, optionally for one owning party.
func (s *Service) ProviderWorkspace(ctx context.Context, tx pgx.Tx, party string) (*Workspace, error) {
	rs, err := s.List(ctx, tx, true)
	if err != nil {
		return nil, err
	}
	ws := &Workspace{Parties: []Party{}, GeneratedAt: time.Now().UTC(), Notes: []string{
		"Commitments are records; the platform measures them but does not enforce them.",
		"Utilization is active allocations over the resource's maximum; resources without a maximum have no utilization figure.",
		"Costs are actual cost records attributed to the resource's connection over the last 30 days."}}
	idx := map[string]int{}
	for _, r := range rs {
		if party != "" && r.OwnerParty != party {
			continue
		}
		full, err := s.Get(ctx, tx, r.ID)
		if err != nil {
			return nil, err
		}
		pr := ProviderResource{Resource: *full, Capacity: full.MaxAllocations, Cost30d: map[string]float64{}, Ownership: []OwnershipEvent{}}
		if pr.Capacity != nil && *pr.Capacity > 0 {
			u := float64(full.Active) / float64(*pr.Capacity)
			pr.Utilization = &u
		}
		rows, err := tx.Query(ctx, `SELECT currency, sum(amount)::float8 FROM cost_records WHERE connection_id=$1 AND kind='actual' AND period_start >= now() - interval '30 days' GROUP BY currency`, full.ConnectionID)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var c string
			var a float64
			if err := rows.Scan(&c, &a); err != nil {
				rows.Close()
				return nil, err
			}
			pr.Cost30d[c] = math.Round(a*100) / 100
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
		if pr.Commitments, err = s.Commitments(ctx, tx, "c.resource_id=$1", r.ID); err != nil {
			return nil, err
		}
		rows, err = tx.Query(ctx, `SELECT ts, actor, action, COALESCE(payload->>'owner_party', payload->>'reason', payload->>'party', payload->>'note', '') FROM audit_log
			WHERE target=$1 AND action LIKE 'resource.%' ORDER BY seq LIMIT 200`, "resource:"+r.ID)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var ev OwnershipEvent
			if err := rows.Scan(&ev.At, &ev.Actor, &ev.Action, &ev.Detail); err != nil {
				rows.Close()
				return nil, err
			}
			pr.Ownership = append(pr.Ownership, ev)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
		i, ok := idx[r.OwnerParty]
		if !ok {
			ws.Parties = append(ws.Parties, Party{Party: r.OwnerParty, Resources: []ProviderResource{}})
			i = len(ws.Parties) - 1
			idx[r.OwnerParty] = i
		}
		p := &ws.Parties[i]
		p.Resources = append(p.Resources, pr)
		p.Active += full.Active
		p.Pending += full.Pending
		if pr.Capacity != nil {
			p.Capacity += *pr.Capacity
		} else {
			p.Unbounded++
		}
		p.Commitments += len(pr.Commitments)
		for _, c := range pr.Commitments {
			if c.State == "active" && c.Kind == "capacity" && c.Progress != nil && *c.Progress < 1 {
				p.AtRisk++
			}
		}
	}
	if party != "" && len(ws.Parties) == 0 {
		return nil, &Error{404, "no resources are owned by " + party}
	}
	return ws, nil
}
