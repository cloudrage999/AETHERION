package repoinit

import (
	"fmt"
	"sort"
	"strings"
)

// Stack profiles and recommendations (CAP-S2P-005). A recommendation is a transparent rule
// score over the stated requirements, not a model's opinion: every point comes with the reason
// that produced it, and the winner comes with a repository-init spec ready to use.

// Profile is one supported technology stack.
type Profile struct {
	ID          string   `json:"id"`
	Language    string   `json:"language"`
	Runtime     string   `json:"runtime"`
	Framework   string   `json:"framework"`
	Tests       string   `json:"tests"`
	Database    string   `json:"database"`
	Image       string   `json:"image"`
	GoodFor     []string `json:"good_for"`
	TradeOffs   []string `json:"trade_offs"`
	Initializes bool     `json:"initializes"` // repository-inits can create it
}

// Profiles are the stacks AETHERION can recommend and initialize.
var Profiles = []Profile{
	{ID: "go-service", Language: "go", Runtime: "Go 1.26, static binary", Framework: "net/http (standard library)", Tests: "go test with httptest",
		Database: "PostgreSQL", Image: "distroless static, non-root", Initializes: true,
		GoodFor:   []string{"APIs and services with low latency and high throughput", "small images and fast cold starts", "infrastructure and CLI tooling"},
		TradeOffs: []string{"fewer data-science and ML libraries than Python", "more code for rapid UI work than JavaScript"}},
	{ID: "python-service", Language: "python", Runtime: "Python 3.13", Framework: "standard library HTTP (swap in FastAPI when needed)", Tests: "pytest",
		Database: "PostgreSQL", Image: "python slim, non-root", Initializes: true,
		GoodFor:   []string{"data processing, analytics and ML", "scripting and automation", "teams that already write Python"},
		TradeOffs: []string{"higher latency and memory per request than Go", "concurrency needs care (GIL, async)"}},
	{ID: "node-service", Language: "node", Runtime: "Node.js 22", Framework: "node:http (swap in Fastify when needed)", Tests: "Vitest",
		Database: "PostgreSQL", Image: "node alpine, non-root", Initializes: true,
		GoodFor:   []string{"web back ends and BFFs next to a JavaScript front end", "real-time and I/O-heavy services", "teams that already write TypeScript or JavaScript"},
		TradeOffs: []string{"CPU-heavy work blocks the event loop", "larger dependency trees to keep patched"}},
	{ID: "generic", Language: "generic", Runtime: "bring your own", Framework: "-", Tests: "smoke script, replace with real tests",
		Database: "-", Image: "-", Initializes: true,
		GoodFor:   []string{"languages AETHERION has no profile for yet"},
		TradeOffs: []string{"no service skeleton or language-specific CI steps"}},
}

// Requirements are what a team states about the product.
type Requirements struct {
	Workload       string   `json:"workload"` // api | web | worker | data | ml | cli
	TeamLanguages  []string `json:"team_languages"`
	Latency        string   `json:"latency,omitempty"`    // low | normal
	Throughput     string   `json:"throughput,omitempty"` // high | normal
	Realtime       bool     `json:"realtime,omitempty"`
	SmallFootprint bool     `json:"small_footprint,omitempty"`
}

// Reason is one scored statement.
type Reason struct {
	Points int    `json:"points"`
	Why    string `json:"why"`
}

// Ranked is one profile's score.
type Ranked struct {
	Profile Profile  `json:"profile"`
	Score   int      `json:"score"`
	Reasons []Reason `json:"reasons"`
}

// Recommendation is the ranked answer.
type Recommendation struct {
	Ranked []Ranked `json:"ranked"`
	// Init is a repository-init spec for the winner; add connection_id and repository.
	Init  Spec   `json:"repository_init"`
	Basis string `json:"basis"`
}

var workloads = map[string]map[string]int{
	"api":    {"go": 3, "node": 2, "python": 1},
	"web":    {"node": 3, "go": 2, "python": 1},
	"worker": {"go": 2, "python": 2, "node": 1},
	"data":   {"python": 3, "go": 1},
	"ml":     {"python": 4},
	"cli":    {"go": 3, "python": 1},
}

// Recommend ranks the profiles for the requirements.
func Recommend(r Requirements) (*Recommendation, error) {
	w, ok := workloads[r.Workload]
	if !ok {
		return nil, bad("workload must be api, web, worker, data, ml or cli")
	}
	if r.Latency != "" && r.Latency != "low" && r.Latency != "normal" {
		return nil, bad("latency must be low or normal")
	}
	if r.Throughput != "" && r.Throughput != "high" && r.Throughput != "normal" {
		return nil, bad("throughput must be high or normal")
	}
	if len(r.TeamLanguages) > 20 {
		return nil, bad("at most 20 team languages")
	}
	team := map[string]bool{}
	for _, l := range r.TeamLanguages {
		l = strings.ToLower(strings.TrimSpace(l))
		switch l {
		case "typescript", "javascript", "js", "ts":
			l = "node"
		case "golang":
			l = "go"
		}
		team[l] = true
	}
	out := &Recommendation{Basis: "rule-based: workload fit, team experience (weighted highest), latency, throughput, real-time and footprint; every point is listed"}
	for _, p := range Profiles {
		if p.ID == "generic" {
			continue
		}
		rk := Ranked{Profile: p, Reasons: []Reason{}}
		add := func(n int, f string, a ...any) {
			if n != 0 {
				rk.Score += n
				rk.Reasons = append(rk.Reasons, Reason{n, fmt.Sprintf(f, a...)})
			}
		}
		add(w[p.Language], "fits %s workloads", r.Workload)
		if team[p.Language] {
			add(4, "the team already works in %s", p.Language)
		} else if len(team) > 0 {
			add(-2, "the team does not list %s", p.Language)
		}
		if r.Latency == "low" {
			add(map[string]int{"go": 2, "node": 1}[p.Language], "low latency requirement")
		}
		if r.Throughput == "high" {
			add(map[string]int{"go": 2, "node": 1, "python": -1}[p.Language], "high throughput requirement")
		}
		if r.Realtime {
			add(map[string]int{"node": 2, "go": 2}[p.Language], "real-time connections")
		}
		if r.SmallFootprint {
			add(map[string]int{"go": 2, "python": -1}[p.Language], "small memory and image footprint")
		}
		out.Ranked = append(out.Ranked, rk)
	}
	sort.SliceStable(out.Ranked, func(i, j int) bool {
		if out.Ranked[i].Score != out.Ranked[j].Score {
			return out.Ranked[i].Score > out.Ranked[j].Score
		}
		return out.Ranked[i].Profile.ID < out.Ranked[j].Profile.ID
	})
	best := out.Ranked[0].Profile
	out.Init = Spec{Language: best.Language, CI: "github_actions", Security: true}
	return out, nil
}
