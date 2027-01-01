// Package catalog loads, validates and renders the master capability catalog
// (catalog/capabilities.yaml). See ADR-0013.
package catalog

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Capability is one entry of the master capability catalog.
type Capability struct {
	ID         string   `yaml:"id" json:"id"`
	Title      string   `yaml:"title" json:"title"`
	Mode       string   `yaml:"mode" json:"mode"`
	Phase      int      `yaml:"phase" json:"phase"`
	Status     string   `yaml:"status" json:"status"`
	Security   string   `yaml:"security" json:"security"`
	Airgap     string   `yaml:"airgap" json:"airgap"`
	Providers  []string `yaml:"providers,omitempty" json:"providers,omitempty"`
	DependsOn  []string `yaml:"depends_on,omitempty" json:"depends_on,omitempty"`
	Acceptance []string `yaml:"acceptance,omitempty" json:"acceptance,omitempty"`
	Evidence   []string `yaml:"evidence,omitempty" json:"evidence,omitempty"`
	Notes      string   `yaml:"notes,omitempty" json:"notes,omitempty"`
	Reason     string   `yaml:"reason,omitempty" json:"reason,omitempty"`
	// Verification is computed from the evidence tests (verification.go); the YAML cannot set it.
	Verification *Verification `yaml:"-" json:"verification,omitempty"`
}

// Domain groups capabilities.
type Domain struct {
	Code         string       `yaml:"code" json:"code"`
	Name         string       `yaml:"name" json:"name"`
	Source       string       `yaml:"source" json:"source"`
	Capabilities []Capability `yaml:"capabilities" json:"capabilities"`
}

// Catalog is the whole file.
type Catalog struct {
	SchemaVersion int      `yaml:"schema_version" json:"schema_version"`
	Domains       []Domain `yaml:"domains" json:"domains"`
}

var (
	idRe       = regexp.MustCompile(`^CAP-[A-Z][A-Z0-9]{2}-\d{3}$`)
	modes      = set("native", "managed", "connected", "extension")
	statuses   = set("planned", "prototype", "beta", "ga", "deprecated", "not_applicable")
	securities = set("low", "medium", "high", "critical")
	airgaps    = set("full", "partial", "connected-only", "na")
)

func set(v ...string) map[string]bool {
	m := map[string]bool{}
	for _, s := range v {
		m[s] = true
	}
	return m
}

// Load parses a catalog file.
func Load(path string) (*Catalog, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Parse parses catalog YAML.
func Parse(b []byte) (*Catalog, error) {
	var c Catalog
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("parse catalog: %w", err)
	}
	return &c, nil
}

// All returns every capability in file order.
func (c *Catalog) All() []Capability {
	var out []Capability
	for _, d := range c.Domains {
		out = append(out, d.Capabilities...)
	}
	return out
}

// IDs returns the set of capability IDs.
func (c *Catalog) IDs() map[string]bool {
	m := map[string]bool{}
	for _, cp := range c.All() {
		m[cp.ID] = true
	}
	return m
}

// Validate enforces the catalog rules from ADR-0013. evidenceExists reports whether
// an evidence reference (a file path, optionally with "#TestName") exists.
func (c *Catalog) Validate(evidenceExists func(string) bool) error {
	var errs []error
	if c.SchemaVersion != 1 {
		errs = append(errs, fmt.Errorf("unsupported schema_version %d", c.SchemaVersion))
	}
	seen := map[string]bool{}
	codes := map[string]bool{}
	for _, d := range c.Domains {
		if codes[d.Code] {
			errs = append(errs, fmt.Errorf("duplicate domain code %s", d.Code))
		}
		codes[d.Code] = true
		for _, cp := range d.Capabilities {
			pfx := "CAP-" + d.Code + "-"
			switch {
			case !idRe.MatchString(cp.ID):
				errs = append(errs, fmt.Errorf("%s: malformed id", cp.ID))
			case !strings.HasPrefix(cp.ID, pfx):
				errs = append(errs, fmt.Errorf("%s: id does not match domain %s", cp.ID, d.Code))
			}
			if seen[cp.ID] {
				errs = append(errs, fmt.Errorf("%s: duplicate id", cp.ID))
			}
			seen[cp.ID] = true
			if strings.TrimSpace(cp.Title) == "" {
				errs = append(errs, fmt.Errorf("%s: empty title", cp.ID))
			}
			if !modes[cp.Mode] {
				errs = append(errs, fmt.Errorf("%s: invalid mode %q", cp.ID, cp.Mode))
			}
			if !statuses[cp.Status] {
				errs = append(errs, fmt.Errorf("%s: invalid status %q", cp.ID, cp.Status))
			}
			if !securities[cp.Security] {
				errs = append(errs, fmt.Errorf("%s: invalid security %q", cp.ID, cp.Security))
			}
			if !airgaps[cp.Airgap] {
				errs = append(errs, fmt.Errorf("%s: invalid airgap %q", cp.ID, cp.Airgap))
			}
			if cp.Phase < 0 || cp.Phase > 15 {
				errs = append(errs, fmt.Errorf("%s: phase %d out of range 0..15", cp.ID, cp.Phase))
			}
			if (cp.Status == "deprecated" || cp.Status == "not_applicable") && cp.Reason == "" {
				errs = append(errs, fmt.Errorf("%s: status %s requires a reason", cp.ID, cp.Status))
			}
			if cp.Status == "beta" || cp.Status == "ga" || cp.Status == "prototype" {
				if len(cp.Evidence) == 0 {
					errs = append(errs, fmt.Errorf("%s: status %s requires evidence (test references)", cp.ID, cp.Status))
				}
			}
			for _, ev := range cp.Evidence {
				if evidenceExists != nil && !evidenceExists(ev) {
					errs = append(errs, fmt.Errorf("%s: evidence %q not found", cp.ID, ev))
				}
			}
		}
	}
	for _, cp := range c.All() {
		for _, dep := range cp.DependsOn {
			if !seen[dep] {
				errs = append(errs, fmt.Errorf("%s: unknown dependency %s", cp.ID, dep))
			}
		}
	}
	return errors.Join(errs...)
}

// Removed returns IDs present in base but missing from c. Deletions are forbidden.
func (c *Catalog) Removed(base *Catalog) []string {
	now := c.IDs()
	var gone []string
	for id := range base.IDs() {
		if !now[id] {
			gone = append(gone, id)
		}
	}
	sort.Strings(gone)
	return gone
}

// Stats summarises counts by status.
type Stats struct {
	Total    int            `json:"total"`
	ByStatus map[string]int `json:"by_status"`
	ByPhase  map[int]int    `json:"by_phase"`
	ByMode   map[string]int `json:"by_mode"`
	// ByVerification counts the started capabilities by what their tests were run against.
	ByVerification map[string]int `json:"by_verification"`
}

// Stats computes summary counts.
func (c *Catalog) Stats() Stats {
	s := Stats{ByStatus: map[string]int{}, ByPhase: map[int]int{}, ByMode: map[string]int{}, ByVerification: map[string]int{}}
	for _, cp := range c.All() {
		s.Total++
		s.ByStatus[cp.Status]++
		s.ByPhase[cp.Phase]++
		s.ByMode[cp.Mode]++
		if cp.Verification != nil {
			s.ByVerification[cp.Verification.Level]++
		}
	}
	return s
}

// DomainMaturity scores how far a domain has come. Each capability counts planned 0,
// prototype 1, beta 2, ga 3; deprecated and not-applicable ones are left out. Score is the
// share of the maximum (all ga), 0-100. EvidencePct is the share of prototype-or-better
// capabilities that name test evidence.
type DomainMaturity struct {
	Code        string         `json:"code"`
	Name        string         `json:"name"`
	Counted     int            `json:"counted"`
	ByStatus    map[string]int `json:"by_status"`
	Score       int            `json:"score"`
	EvidencePct int            `json:"evidence_pct"`
	Level       string         `json:"level"` // planned | emerging | developing | established
}

var weight = map[string]int{"planned": 0, "prototype": 1, "beta": 2, "ga": 3}

// Maturity scores every domain and the catalog as a whole.
func (c *Catalog) Maturity() ([]DomainMaturity, DomainMaturity) {
	out := []DomainMaturity{}
	total := DomainMaturity{Code: "ALL", Name: "Whole catalog", ByStatus: map[string]int{}}
	var tw, tev, tbuilt int
	for _, d := range c.Domains {
		m := DomainMaturity{Code: d.Code, Name: d.Name, ByStatus: map[string]int{}}
		var w, ev, built int
		for _, cp := range d.Capabilities {
			m.ByStatus[cp.Status]++
			total.ByStatus[cp.Status]++
			wt, ok := weight[cp.Status]
			if !ok {
				continue
			}
			m.Counted++
			w += wt
			if wt > 0 {
				built++
				if len(cp.Evidence) > 0 {
					ev++
				}
			}
		}
		m.Score, m.EvidencePct, m.Level = score(w, m.Counted), pct(ev, built), level(w, m.Counted)
		out = append(out, m)
		total.Counted += m.Counted
		tw, tev, tbuilt = tw+w, tev+ev, tbuilt+built
	}
	total.Score, total.EvidencePct, total.Level = score(tw, total.Counted), pct(tev, tbuilt), level(tw, total.Counted)
	return out, total
}

func score(w, n int) int {
	if n == 0 {
		return 0
	}
	return (w*100 + (3*n)/2) / (3 * n)
}

func pct(a, b int) int {
	if b == 0 {
		return 0
	}
	return a * 100 / b
}

func level(w, n int) string {
	if n == 0 || w == 0 {
		return "planned"
	}
	avg := float64(w) / float64(n)
	switch {
	case avg >= 2:
		return "established"
	case avg >= 1:
		return "developing"
	}
	return "emerging"
}
