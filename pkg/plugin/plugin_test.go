package plugin

import (
	"context"
	"errors"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/aetherion/aetherion/pkg/provider"
)

// The test binary doubles as the plugin: started by a Host, it serves a test provider and secret
// store instead of running the tests.
func TestMain(m *testing.M) {
	if os.Getenv(EnvMagic) == MagicValue {
		version := ProtocolVersion
		for _, a := range os.Args[1:] {
			if a == "-proto=2" {
				version = 2
			}
		}
		if err := serve(Plugins{Provider: testProvider{}, SecretStore: testStore{}}, version, os.Stdout, os.Stdin); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

type testProvider struct{}

func (testProvider) Describe() provider.Capabilities {
	return provider.Capabilities{Name: "plugtest", ContractVersion: provider.ContractVersion,
		Operations: []provider.OperationSpec{{Name: "plugtest.set", Support: provider.Supported}}}
}
func (testProvider) ValidateConfig(cfg map[string]any) error {
	if cfg["host"] == nil {
		return provider.Permanent("host is required", nil)
	}
	return nil
}
func (testProvider) Health(ctx context.Context, c provider.Connection) error {
	switch c.Config["probe"] {
	case "env":
		var keys []string
		for _, kv := range os.Environ() {
			k, _, _ := strings.Cut(kv, "=")
			keys = append(keys, k)
		}
		sort.Strings(keys)
		return provider.Business("%s", strings.Join(keys, ","))
	case "secret":
		return provider.Business("secret=%s", c.Secret)
	case "crash":
		os.Exit(3)
	case "rate":
		return provider.RateLimited("slow down", 0, nil)
	}
	return nil
}
func (testProvider) Discover(ctx context.Context, c provider.Connection) (*provider.Observation, error) {
	return &provider.Observation{Entities: []provider.EntityObservation{{Type: "t", ProviderRef: "t:1", Name: "one"}}}, nil
}
func (testProvider) Plan(ctx context.Context, c provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	if r.Params["fail"] == true {
		return nil, provider.Business("precondition %s not met", "x")
	}
	return &provider.Plan{Exact: true, Statements: []string{"set " + r.Params["key"].(string)}}, nil
}
func (testProvider) Apply(ctx context.Context, c provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	return &provider.ApplyResult{Applied: true}, nil
}
func (testProvider) Verify(ctx context.Context, c provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	return &provider.VerifyResult{Outcome: provider.Verified, Facts: map[string]any{"n": 1}}, nil
}

type testStore struct{}

func (testStore) Resolve(ctx context.Context, p string) (string, error) {
	if p == "db/password" {
		return "s3cr3t", nil
	}
	return "", provider.WithCode(provider.Permanent("no secret at "+p, nil), provider.CodeNotFound)
}

func TestPluginProcess(t *testing.T) {
	t.Setenv("AETHER_SECRET_HOST_ONLY", "must-not-leak")
	exe, _ := os.Executable()
	ctx := context.Background()
	p, err := Load(ctx, exe)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Host.Close()
	if p.Describe().Name != "plugtest" {
		t.Fatalf("describe: %+v", p.Describe())
	}
	if err := p.ValidateConfig(map[string]any{}); err == nil || !strings.Contains(err.Error(), "host is required") {
		t.Fatalf("validate: %v", err)
	}
	c := provider.Connection{ID: "c", Config: map[string]any{"host": "x"}, Secret: "pw-123"}
	pl, err := p.Plan(ctx, c, provider.ChangeRequest{Operation: "plugtest.set", Params: map[string]any{"key": "k"}})
	if err != nil || pl.Statements[0] != "set k" {
		t.Fatalf("plan: %+v %v", pl, err)
	}
	// Error classes and codes survive the process boundary.
	_, err = p.Plan(ctx, c, provider.ChangeRequest{Operation: "plugtest.set", Params: map[string]any{"fail": true}})
	var pe *provider.Error
	if !errors.As(err, &pe) || pe.Class != provider.ClassBusiness || pe.Msg != "precondition x not met" {
		t.Fatalf("business error: %#v", err)
	}
	err = p.Health(ctx, provider.Connection{Config: map[string]any{"probe": "rate"}})
	if !errors.As(err, &pe) || pe.Class != provider.ClassTransient || pe.Code != provider.CodeRateLimited {
		t.Fatalf("rate limited: %#v", err)
	}
	// The connection secret reaches the plugin for the call; the host's environment does not.
	if err := p.Health(ctx, provider.Connection{Config: map[string]any{"probe": "secret"}, Secret: "pw-123"}); err == nil || !strings.Contains(err.Error(), "secret=pw-123") {
		t.Fatalf("secret: %v", err)
	}
	err = p.Health(ctx, provider.Connection{Config: map[string]any{"probe": "env"}})
	if err == nil || err.Error() != "AETHER_PLUGIN_DIR,AETHER_PLUGIN_MAGIC,HOME,PATH,TMPDIR" {
		t.Fatalf("plugin environment: %v", err)
	}
	v, err := p.Verify(ctx, c, provider.ChangeRequest{Operation: "plugtest.set"})
	if err != nil || v.Facts["n"] != float64(1) {
		t.Fatalf("verify: %+v %v", v, err)
	}
	// A crash fails the call as transient; the next call starts a new process.
	pid := p.Host.Pid()
	err = p.Health(ctx, provider.Connection{Config: map[string]any{"probe": "crash"}})
	if !errors.As(err, &pe) || pe.Class != provider.ClassTransient {
		t.Fatalf("crash: %#v", err)
	}
	if o, err := p.Discover(ctx, c); err != nil || len(o.Entities) != 1 || p.Host.Starts() != 2 || p.Host.Pid() == pid {
		t.Fatalf("restart: %v starts=%d", err, p.Host.Starts())
	}
	// Secret stores.
	sc := &SecretClient{Host: p.Host}
	if v, err := sc.Resolve(ctx, "db/password"); err != nil || v != "s3cr3t" {
		t.Fatalf("resolve: %q %v", v, err)
	}
	if _, err := sc.Resolve(ctx, "nope"); !errors.As(err, &pe) || pe.Code != provider.CodeNotFound {
		t.Fatalf("missing secret: %#v", err)
	}
}

func TestPluginProtocolMismatch(t *testing.T) {
	exe, _ := os.Executable()
	_, err := Load(context.Background(), exe, "-proto=2")
	if err == nil || !strings.Contains(err.Error(), "speaks protocol 2; this host speaks 1") {
		t.Fatalf("mismatch: %v", err)
	}
	if err := Serve(Plugins{Provider: testProvider{}}); !errors.Is(err, ErrNotPlugin) {
		t.Fatalf("serve outside a host: %v", err)
	}
}
