package providertest

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/aetherion/aetherion/pkg/provider"
)

// fake is a provider whose behaviour the kit's tests control.
type fake struct {
	caps      provider.Capabilities
	noopAfter bool // re-plan after apply is a noop
	applied   bool
	obs       *provider.Observation
}

func (f *fake) Describe() provider.Capabilities     { return f.caps }
func (f *fake) ValidateConfig(map[string]any) error { return nil }
func (f *fake) Health(context.Context, provider.Connection) error {
	return provider.WithCode(provider.Permanent("no", nil), provider.CodeAuth)
}
func (f *fake) Discover(context.Context, provider.Connection) (*provider.Observation, error) {
	return f.obs, nil
}
func (f *fake) Plan(_ context.Context, _ provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	if r.Params["bad"] == true {
		return nil, provider.Business("bad input")
	}
	if f.applied && f.noopAfter {
		return &provider.Plan{Noop: true}, nil
	}
	return &provider.Plan{Changes: []provider.PlannedChange{{Action: "create"}}}, nil
}
func (f *fake) Apply(context.Context, provider.Connection, provider.ChangeRequest) (*provider.ApplyResult, error) {
	f.applied = true
	return &provider.ApplyResult{Applied: true}, nil
}
func (f *fake) Verify(context.Context, provider.Connection, provider.ChangeRequest) (*provider.VerifyResult, error) {
	return &provider.VerifyResult{Outcome: provider.Verified}, nil
}

func newFake(noopAfter bool) *fake {
	return &fake{noopAfter: noopAfter, caps: provider.Capabilities{Name: "fake", DisplayName: "Fake", Category: "test", Version: "1.0.0",
		ContractVersion: provider.ContractVersion, TestedVersions: []string{"none"}, Limitations: []string{"fake"}, CatalogIDs: []string{"CAP-PRV-006"},
		Operations: []provider.OperationSpec{{Name: "fake.make", Description: "d", BaseRisk: "low", Rollback: "r", Idempotent: true}}},
		obs: &provider.Observation{Entities: []provider.EntityObservation{{Type: "fake.thing", ProviderRef: "fake://a"}, {Type: "fake.thing", ProviderRef: "fake://a"}}}}
}

func byCheck(rs []Result) map[string]Result {
	out := map[string]Result{}
	for _, r := range rs {
		out[r.Check] = r
	}
	return out
}

// TestConformanceRecording checks the kit records what it observes, including failures the
// test itself does not assert, and writes the report when the test ends.
func TestConformanceRecording(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("AETHER_CONFORMANCE_DIR", dir)
	var name string
	t.Run("run", func(t *testing.T) {
		name = t.Name()
		f := newFake(false) // not idempotent in practice, and discovery has a duplicate ref
		Describe(t, f)
		Refused(t, f, provider.Connection{}, "fake.make", map[string]any{"bad": true})
		Cycle(t, f, provider.Connection{}, "fake.make", nil, provider.Verified)
		Discover(t, f, provider.Connection{})
		AuthRefused(t, f, provider.Connection{})
		got := byCheck(Recorded(t, f))
		if !got[CheckDeclaration].Passed || !got[CheckRefusal].Passed || !got[CheckVerified].Passed || !got[CheckAuth].Passed {
			t.Fatalf("passing checks: %+v", got)
		}
		if got[CheckIdempotent].Passed || got[CheckDiscovery].Passed {
			t.Fatalf("the kit must record the failed idempotency and discovery checks: %+v", got)
		}
	})
	b, err := os.ReadFile(filepath.Join(dir, "fake."+unsafeName.ReplaceAllString(name, "_")+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var rep Report
	if err := json.Unmarshal(b, &rep); err != nil || rep.Provider != "fake" || len(rep.Results) != 6 {
		t.Fatalf("report: %+v %v", rep, err)
	}
}

func TestDeclarationProblems(t *testing.T) {
	c := newFake(true).caps
	if p := declarationProblems(c); len(p) != 0 {
		t.Fatal(p)
	}
	c.Operations = append(c.Operations, c.Operations[0])
	c.ContractVersion = "2.0"
	c.Operations[0].Deprecated = &provider.Deprecation{Since: "1.0.0"}
	if p := declarationProblems(c); len(p) != 3 {
		t.Fatalf("want duplicate, contract and deprecation problems: %v", p)
	}
}
