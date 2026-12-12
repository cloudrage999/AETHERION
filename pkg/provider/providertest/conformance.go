package providertest

// Conformance recording (CAP-PRV-006). Every helper in this package records what it observed
// about the provider under test: whether the declaration is complete, whether invalid input
// is refused with a business error before anything is changed, whether each operation's
// apply was verified, whether an idempotent operation re-plans as a noop after it ran, and
// whether discovery returns well-formed, unique references whose relationships point at
// discovered entities.
//
// With AETHER_CONFORMANCE_DIR set, each test writes its report to
// <dir>/<provider>.<Test>.json when it ends; tools/providermatrix turns the reports into the
// provider capability matrix (CAP-PRV-007). Recording never fails a test by itself: a test
// fails only on what it asserts, and the report shows everything else as it was observed.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
)

// Check names.
const (
	CheckDeclaration = "declaration"     // Describe is complete and consistent
	CheckRefusal     = "refuses_invalid" // invalid input is refused with a business error at plan time
	CheckVerified    = "verified"        // apply then verify reached the expected outcome
	CheckIdempotent  = "idempotent"      // an idempotent operation re-plans as a noop after it ran
	CheckDiscovery   = "discovery"       // references are unique and relationships resolve
	CheckAuth        = "auth_failure"    // bad credentials are classified as an auth failure
)

// Result is one observed check.
type Result struct {
	Check     string `json:"check"`
	Operation string `json:"operation,omitempty"`
	Passed    bool   `json:"passed"`
	Detail    string `json:"detail,omitempty"`
}

// Report is one test's conformance record for one provider.
type Report struct {
	Provider        string    `json:"provider"`
	Version         string    `json:"version"`
	ContractVersion string    `json:"contract_version"`
	TestedVersions  []string  `json:"tested_versions"`
	Test            string    `json:"test"`
	RunAt           time.Time `json:"run_at"`
	Results         []Result  `json:"results"`
}

var (
	recMu sync.Mutex
	recs  = map[string]*Report{} // key: test name + provider
)

func record(t testing.TB, p provider.Provider, r Result) {
	t.Helper()
	c := p.Describe()
	key := t.Name() + "\x00" + c.Name
	recMu.Lock()
	rep, ok := recs[key]
	if !ok {
		rep = &Report{Provider: c.Name, Version: c.Version, ContractVersion: c.ContractVersion, TestedVersions: c.TestedVersions, Test: t.Name(), RunAt: time.Now().UTC()}
		recs[key] = rep
	}
	rep.Results = append(rep.Results, r)
	recMu.Unlock()
	if !ok {
		t.Cleanup(func() { flush(t, key) })
	}
}

var unsafeName = regexp.MustCompile(`[^A-Za-z0-9_.-]+`)

func flush(t testing.TB, key string) {
	recMu.Lock()
	rep := recs[key]
	delete(recs, key)
	recMu.Unlock()
	dir := os.Getenv("AETHER_CONFORMANCE_DIR")
	if dir == "" || rep == nil || t.Skipped() {
		return
	}
	if t.Failed() {
		rep.Results = append(rep.Results, Result{Check: "test", Passed: false, Detail: "the test failed"})
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Logf("conformance: %v", err)
		return
	}
	b, _ := json.MarshalIndent(rep, "", "  ")
	name := rep.Provider + "." + unsafeName.ReplaceAllString(rep.Test, "_") + ".json"
	if err := os.WriteFile(filepath.Join(dir, name), append(b, '\n'), 0o644); err != nil {
		t.Logf("conformance: %v", err)
	}
}

// Recorded returns the results recorded so far in this test for p (for the kit's own tests).
func Recorded(t testing.TB, p provider.Provider) []Result {
	recMu.Lock()
	defer recMu.Unlock()
	if r := recs[t.Name()+"\x00"+p.Describe().Name]; r != nil {
		return append([]Result(nil), r.Results...)
	}
	return nil
}

// declarationProblems lists what is missing or inconsistent in a declaration.
func declarationProblems(c provider.Capabilities) []string {
	var out []string
	if c.Name == "" || c.Version == "" || c.DisplayName == "" || c.Category == "" {
		out = append(out, "name, version, display name and category are required")
	}
	if c.ContractVersion != provider.ContractVersion {
		out = append(out, fmt.Sprintf("contract version %q, the host speaks %q", c.ContractVersion, provider.ContractVersion))
	}
	if len(c.TestedVersions) == 0 {
		out = append(out, "no tested versions")
	}
	if len(c.Limitations) == 0 {
		out = append(out, "no limitations stated")
	}
	if len(c.CatalogIDs) == 0 && !c.Simulated {
		out = append(out, "no catalog capability ids")
	}
	seen := map[string]bool{}
	for _, o := range c.Operations {
		switch {
		case seen[o.Name]:
			out = append(out, "operation "+o.Name+" declared twice")
		case !strings.HasPrefix(o.Name, c.Name+".") && !strings.Contains(o.Name, "."):
			out = append(out, "operation "+o.Name+" is not namespaced")
		case o.Description == "" || o.BaseRisk == "" || o.Rollback == "":
			out = append(out, "operation "+o.Name+" lacks description, risk or rollback")
		}
		seen[o.Name] = true
		if o.Deprecated != nil && (o.Deprecated.Since == "" || o.Deprecated.Note == "") {
			out = append(out, "operation "+o.Name+" is deprecated without since and a note")
		}
	}
	if d := c.Deprecated; d != nil && (d.Since == "" || d.Note == "") {
		out = append(out, "the provider is deprecated without since and a note")
	}
	return out
}

func recordCycle(t testing.TB, p provider.Provider, conn provider.Connection, op string, params map[string]any, want, got string, checks []provider.Check) {
	t.Helper()
	detail := fmt.Sprintf("outcome %s, expected %s", got, want)
	record(t, p, Result{Check: CheckVerified, Operation: op, Passed: got == want, Detail: detail})
	spec, ok := p.Describe().Operation(op)
	if !ok || !spec.Idempotent || got != provider.Verified {
		return
	}
	pl, err := p.Plan(context.Background(), conn, provider.ChangeRequest{Operation: op, Params: params})
	switch {
	case err != nil:
		record(t, p, Result{Check: CheckIdempotent, Operation: op, Passed: false, Detail: "re-plan failed: " + err.Error()})
	default:
		// A read-only operation (a check or a test restore) plans the same work every time;
		// it is idempotent when it plans no create, update or delete.
		mutates := false
		for _, c := range pl.Changes {
			if c.Action == "create" || c.Action == "update" || c.Action == "delete" || c.Action == "replace" {
				mutates = true
			}
		}
		ok := pl.Noop || !mutates
		record(t, p, Result{Check: CheckIdempotent, Operation: op, Passed: ok, Detail: fmt.Sprintf("re-plan noop=%v, mutating changes=%v", pl.Noop, mutates)})
	}
}

func recordRefusal(t testing.TB, p provider.Provider, op string, err error) {
	t.Helper()
	n := provider.Normalize(err)
	ok := n.Class == provider.ClassBusiness || n.Class == provider.ClassPermanent
	record(t, p, Result{Check: CheckRefusal, Operation: op, Passed: ok, Detail: fmt.Sprintf("class %s, code %s", n.Class, n.Code)})
}

func recordDiscovery(t testing.TB, p provider.Provider, obs *provider.Observation) {
	t.Helper()
	refs := map[string]bool{}
	var problems []string
	for _, e := range obs.Entities {
		switch {
		case e.ProviderRef == "" || e.Type == "":
			problems = append(problems, "an entity lacks a type or reference")
		case refs[e.ProviderRef]:
			problems = append(problems, "duplicate reference "+e.ProviderRef)
		}
		refs[e.ProviderRef] = true
	}
	dangling := map[string]bool{}
	for _, r := range obs.Relationships {
		for _, ref := range []string{r.SrcRef, r.DstRef} {
			if !refs[ref] {
				dangling[ref] = true
			}
		}
	}
	detail := fmt.Sprintf("%d entities, %d relationships", len(obs.Entities), len(obs.Relationships))
	if len(dangling) > 0 {
		// Relationships to things outside the observation (for example a node another provider
		// discovers) are allowed; they are reported, not failed.
		ds := make([]string, 0, len(dangling))
		for d := range dangling {
			ds = append(ds, d)
		}
		sort.Strings(ds)
		if len(ds) > 3 {
			ds = append(ds[:3], "...")
		}
		detail += fmt.Sprintf("; %d relationship end(s) outside the observation: %s", len(dangling), strings.Join(ds, ", "))
	}
	if len(problems) > 0 {
		detail += "; " + strings.Join(problems, "; ")
	}
	record(t, p, Result{Check: CheckDiscovery, Passed: len(problems) == 0 && len(obs.Entities) > 0, Detail: detail})
}

// AuthRefused requires Health with bad credentials to fail as an auth failure, and records it.
func AuthRefused(t *testing.T, p provider.Provider, bad provider.Connection) {
	t.Helper()
	err := p.Health(context.Background(), bad)
	n := provider.Normalize(err)
	ok := err != nil && n.Code == provider.CodeAuth
	record(t, p, Result{Check: CheckAuth, Passed: ok, Detail: fmt.Sprintf("error %v, code %s", err, n.Code)})
	if !ok {
		t.Fatalf("bad credentials must be an auth failure: %v", err)
	}
}
