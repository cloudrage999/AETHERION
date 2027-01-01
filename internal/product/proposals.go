package product

// Architecture proposals (CAP-S2P-004) and acceptance.

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/blueprint"
	"github.com/aetherion/aetherion/internal/evidence"
	"github.com/aetherion/aetherion/internal/ops"
	"github.com/aetherion/aetherion/internal/repoinit"
	"github.com/aetherion/aetherion/internal/tenancy"
	"github.com/aetherion/aetherion/pkg/clip"
)

func providersOf(p Proposal) []string {
	var out []string
	for _, c := range p.Components {
		if c.Provider != "" && !slices.Contains(out, c.Provider) {
			out = append(out, c.Provider)
		}
	}
	slices.Sort(out)
	return out
}

// Component is one building block of a proposal.
type Component struct {
	Kind      string `json:"kind"`      // application | database | cache | broker | load_balancer | identity
	Choice    string `json:"choice"`    // e.g. PostgreSQL
	Provider  string `json:"provider"`  // AETHERION provider that manages it, when there is one
	Instances int    `json:"instances"` // planned instance count
	Why       string `json:"why"`
}

// BlueprintMatch is a published blueprint that can install part of a proposal.
type BlueprintMatch struct {
	Name      string   `json:"name"`
	Version   string   `json:"version"`
	Providers []string `json:"providers"`
}

// Proposal is one architecture alternative.
type Proposal struct {
	Key         string            `json:"key"`
	Title       string            `json:"title"`
	Summary     string            `json:"summary"`
	Stack       repoinit.Profile  `json:"stack"`
	Components  []Component       `json:"components"`
	Score       int               `json:"score"`
	Reasons     []repoinit.Reason `json:"reasons"`
	Tradeoffs   []string          `json:"tradeoffs"`
	CostClass   string            `json:"cost_class"` // low | medium | high (relative; not a price)
	SLO         *float64          `json:"availability_slo,omitempty"`
	Blueprints  []BlueprintMatch  `json:"blueprints"`
	Recommended bool              `json:"recommended"`
}

// Proposals is the answer for an approved specification.
type Proposals struct {
	IdeaID      string     `json:"idea_id"`
	SpecVersion int        `json:"spec_version"`
	SpecDigest  string     `json:"spec_digest"`
	Proposals   []Proposal `json:"proposals"`
	Basis       string     `json:"basis"`
}

type shape struct {
	key, title, summary string
	tradeoffs           []string
	cost                string
}

// Propose derives two or three architecture alternatives from the approved specification.
func (s *Service) Propose(ctx context.Context, tx pgx.Tx, ideaID string) (*Proposals, error) {
	x, err := s.GetIdea(ctx, tx, ideaID)
	if err != nil {
		return nil, err
	}
	sp, err := s.approvedSpec(ctx, tx, ideaID)
	if err != nil {
		return nil, err
	}
	a := sp.Document.Answers
	str := func(k string) string { v, _ := a[k].(string); return v }
	flag := func(k string) bool { v, _ := a[k].(bool); return v }

	rec, err := repoinit.Recommend(repoinit.Requirements{Workload: str("workload"), TeamLanguages: strs(a["team_languages"]), Latency: str("latency"),
		Realtime: flag("realtime"), SmallFootprint: x.Constraints.BudgetMonthly > 0 && x.Constraints.BudgetMonthly < 200})
	if err != nil {
		return nil, bad("stack: %v", err)
	}
	stack := rec.Ranked[0]
	var slo *float64
	if v, err := strconv.ParseFloat(str("availability"), 64); err == nil {
		slo = &v
	}
	ha := str("availability") == "99.9" || str("availability") == "99.95"
	big := str("users_expected") == "over_1m"
	mid := str("users_expected") == "10k_1m"
	budget := x.Constraints.BudgetMonthly

	appInstances := 1
	if ha || mid || big {
		appInstances = 2
	}
	if big {
		appInstances = 4
	}
	dbInstances := 1
	if ha {
		dbInstances = 2
	}
	base := func(app int, db int) []Component {
		cs := []Component{
			{Kind: "application", Choice: stack.Profile.Runtime + " (" + stack.Profile.Framework + ")", Instances: app, Why: "highest-ranked stack for the workload and the team"},
			{Kind: "database", Choice: "PostgreSQL", Provider: "postgresql", Instances: db, Why: "relational data with verified backups and point-in-time recovery"},
		}
		if db > 1 {
			cs[1].Why += "; a streaming replica for failover"
		}
		if app > 1 {
			cs = append(cs, Component{Kind: "load_balancer", Choice: "HAProxy", Provider: "haproxy", Instances: 1, Why: "spreads traffic over the application instances and drains them during deployments"})
		}
		if a["auth"] == "sso" {
			cs = append(cs, Component{Kind: "identity", Choice: "customer IdP over OIDC/SAML", Instances: 0, Why: "the specification asks for single sign-on"})
		}
		return cs
	}

	shapes := []shape{{key: "modular-monolith", title: "Modular monolith on PostgreSQL",
		summary:   "One deployable application with enforced module boundaries and one PostgreSQL database.",
		tradeoffs: []string{"simplest to build, deploy and debug", "scales by adding identical instances; one module's load spike affects the others", "splitting a module out later needs its own data first"},
		cost:      "low"}}
	if big || flag("realtime") || mid {
		shapes = append(shapes, shape{key: "services-broker", title: "Services with a message broker",
			summary:   "A few services split along the busiest features, talking through a message broker, each with its own schema.",
			tradeoffs: []string{"busy parts scale and deploy on their own", "more moving parts: broker, contracts between services, distributed tracing", "needs a team that can operate a broker"},
			cost:      "high"})
	}
	if budget > 0 && budget < 200 || str("users_expected") == "under_100" {
		shapes = append(shapes, shape{key: "single-node", title: "Single node, smallest footprint",
			summary:   "Application and PostgreSQL on one host, backed up off-site; move to the modular monolith when users grow.",
			tradeoffs: []string{"cheapest and fastest to launch", "the host is a single point of failure; availability is best effort", "growing means a migration later"},
			cost:      "low"})
	}

	bps, err := s.Blueprints.List(ctx, tx, blueprint.StatusPublished)
	if err != nil {
		return nil, err
	}
	out := &Proposals{IdeaID: ideaID, SpecVersion: sp.Version, SpecDigest: sp.Digest, Proposals: []Proposal{},
		Basis: "rule-based: stack ranking from the team's languages and workload, topology from scale, availability, realtime and budget answers; cost classes are relative, not prices"}
	for _, sh := range shapes {
		p := Proposal{Key: sh.key, Title: sh.title, Summary: sh.summary, Stack: stack.Profile, Tradeoffs: sh.tradeoffs, CostClass: sh.cost, SLO: slo, Blueprints: []BlueprintMatch{}}
		add := func(n int, why string) {
			p.Score += n
			p.Reasons = append(p.Reasons, repoinit.Reason{Points: n, Why: why})
		}
		switch sh.key {
		case "modular-monolith":
			p.Components = base(appInstances, dbInstances)
			add(3, "fits most products at launch; one deployment to run")
			if big {
				add(-2, "over a million users will strain a single deployable")
			}
			if ha {
				add(1, "two instances and a replica meet the availability target")
			}
		case "services-broker":
			p.Components = append(base(appInstances, dbInstances), Component{Kind: "broker", Choice: "Kafka-compatible broker", Provider: "kafka", Instances: 3,
				Why: "decouples busy features and carries live updates"})
			if big {
				add(3, "the expected user count needs parts to scale on their own")
			}
			if flag("realtime") {
				add(2, "live updates fit a broker")
			}
			if len(strs(a["team_languages"])) <= 1 {
				add(-1, "a small, single-language team will find several services costly to run")
			}
			if budget > 0 && budget < 1000 {
				add(-2, fmt.Sprintf("a broker cluster is hard to fit into %.0f %s a month", budget, x.Constraints.Currency))
			}
		case "single-node":
			p.Components = base(1, 1)
			p.SLO = nil
			add(2, "smallest bill and fastest launch")
			if ha {
				add(-4, "a single host cannot meet the availability target")
			}
			if budget > 0 && budget < 200 {
				add(2, fmt.Sprintf("fits a budget of %.0f %s a month", budget, x.Constraints.Currency))
			}
		}
		if flag("payments") {
			p.Tradeoffs = append(p.Tradeoffs, "payments go through a PCI DSS provider; card data stays out of every component")
		}
		if flag("personal_data") {
			p.Tradeoffs = append(p.Tradeoffs, "personal data needs encryption at rest, audited access and the stated residency: "+str("data_residency"))
		}
		// Published blueprints whose bindings use only this proposal's providers.
		have := map[string]bool{}
		for _, c := range p.Components {
			if c.Provider != "" {
				have[c.Provider] = true
			}
		}
		for _, bp := range bps {
			full, err := s.Blueprints.Get(ctx, tx, bp.ID)
			if err != nil {
				continue
			}
			spec, err := blueprint.FromJSON(full.Spec)
			if err != nil || len(spec.Bindings) == 0 {
				continue
			}
			var provs []string
			fits := true
			for _, b := range spec.Bindings {
				if !have[b.Provider] {
					fits = false
					break
				}
				provs = append(provs, b.Provider)
			}
			if fits {
				slices.Sort(provs)
				p.Blueprints = append(p.Blueprints, BlueprintMatch{Name: bp.Name, Version: bp.Version, Providers: slices.Compact(provs)})
			}
		}
		out.Proposals = append(out.Proposals, p)
	}
	sort.SliceStable(out.Proposals, func(i, j int) bool { return out.Proposals[i].Score > out.Proposals[j].Score })
	out.Proposals[0].Recommended = true
	return out, nil
}

// Acceptance is the result of accepting a proposal.
type Acceptance struct {
	Idea           *Idea         `json:"idea"`
	Proposal       Proposal      `json:"proposal"`
	ServiceID      string        `json:"service_id"`
	ProjectID      string        `json:"project_id"`
	SLOID          *string       `json:"slo_id,omitempty"`
	RepositoryInit repoinit.Spec `json:"repository_init"`
	EvidenceID     string        `json:"evidence_id"`
}

// Accept records the decision with evidence, creates the operations service (and its
// availability SLO) and returns a repository-init spec for the chosen stack.
func (s *Service) Accept(ctx context.Context, tx pgx.Tx, tenantID, cellID, userID, actor, ideaID, key string) (*Acceptance, error) {
	x, err := s.GetIdea(ctx, tx, ideaID)
	if err != nil {
		return nil, err
	}
	if x.Status == "accepted" {
		return nil, conflict("an architecture is already accepted for this idea")
	}
	ps, err := s.Propose(ctx, tx, ideaID)
	if err != nil {
		return nil, err
	}
	var chosen *Proposal
	for i := range ps.Proposals {
		if ps.Proposals[i].Key == key {
			chosen = &ps.Proposals[i]
		}
	}
	if chosen == nil {
		return nil, notFound("proposal " + key)
	}
	tier := 3
	if chosen.SLO != nil {
		tier = 2
		if *chosen.SLO >= 99.9 {
			tier = 1
		}
	}
	in := ops.ServiceInput{Name: x.Name, Title: &x.Title, Tier: &tier}
	if userID != "" {
		in.OwnerID = &userID
	}
	svc, err := s.Ops.CreateService(ctx, tx, tenantID, cellID, actor, in)
	if err != nil {
		return nil, fmt.Errorf("service: %w", err)
	}
	// The product's project: its environments are provisioned there, from resources allocated
	// to it (CAP-RPF-005).
	var taken int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM projects WHERE slug=$1`, x.Name).Scan(&taken); err != nil {
		return nil, err
	}
	if taken > 0 {
		return nil, conflict("a project with slug %s exists; the product needs its own", x.Name)
	}
	proj, err := tenancy.CreateProject(ctx, tx, tenantID, cellID, x.Name, x.Title, x.Problem, actor)
	if err != nil {
		return nil, fmt.Errorf("project: %w", err)
	}
	out := &Acceptance{Proposal: *chosen, ServiceID: svc.ID, ProjectID: proj.ID}
	if chosen.SLO != nil {
		slo, err := s.Ops.CreateSLO(ctx, tx, tenantID, cellID, actor, ops.SLOInput{ServiceID: svc.ID, Name: "availability", SLI: "share of requests answered without a server error", Objective: *chosen.SLO})
		if err != nil {
			return nil, fmt.Errorf("slo: %w", err)
		}
		out.SLOID = &slo.ID
	}
	var workload string
	if sp, err := s.approvedSpec(ctx, tx, ideaID); err == nil {
		workload, _ = sp.Document.Answers["workload"].(string)
	}
	rec, err := repoinit.Recommend(repoinit.Requirements{Workload: workload, TeamLanguages: []string{chosen.Stack.Language}})
	if err == nil {
		out.RepositoryInit = rec.Init
	}
	out.RepositoryInit.Description = x.Title + ": " + x.Problem
	if len(out.RepositoryInit.Description) > 300 {
		out.RepositoryInit.Description = clip.Text(out.RepositoryInit.Description, 300)
	}
	decision := map[string]any{"proposal": chosen.Key, "title": chosen.Title, "spec_version": ps.SpecVersion, "spec_digest": ps.SpecDigest,
		"accepted_by": actor, "accepted_at": time.Now().UTC(), "service_id": svc.ID, "project_id": proj.ID, "providers": providersOf(*chosen)}
	b := &evidence.Bundle{Subject: "product_idea:" + ideaID, Kind: "architecture_decision", CreatedAt: time.Now().UTC(), Summary: decision}
	for _, part := range []struct {
		n string
		v any
	}{{"proposals", ps}, {"chosen", chosen}} {
		it, err := evidence.NewItem(part.n, part.v)
		if err != nil {
			return nil, err
		}
		b.Items = append(b.Items, it)
	}
	rec2, err := s.Evidence.Save(ctx, tx, tenantID, cellID, b)
	if err != nil {
		return nil, err
	}
	out.EvidenceID = rec2.ID
	decision["evidence_id"] = rec2.ID
	dj, _ := json.Marshal(decision)
	if _, err := tx.Exec(ctx, `UPDATE product_ideas SET status='accepted', service_id=$2, decision=$3, project_id=$4, updated_at=now() WHERE id=$1`, ideaID, svc.ID, dj, proj.ID); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "product_architecture.accepted", "product_idea:"+ideaID,
		map[string]any{"proposal": chosen.Key, "service_id": svc.ID, "evidence_id": rec2.ID, "stack": strings.ToLower(chosen.Stack.Language)}); err != nil {
		return nil, err
	}
	if out.Idea, err = s.GetIdea(ctx, tx, ideaID); err != nil {
		return nil, err
	}
	return out, nil
}
