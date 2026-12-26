// Package opentofu runs OpenTofu (Terraform-compatible) modules in the execution plane.
// Each connection is a workspace with local state on the worker. Modules run in a sandboxed
// working directory with a minimal environment: no local-exec or external data sources,
// providers only from an allowlist, provider credentials only from the connection secret,
// and no apply for changes that come from untrusted pull requests.
package opentofu

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
)

// Name is the provider identifier.
const Name = "opentofu"

// BuiltinProvider is always allowed (terraform_data needs no download).
const BuiltinProvider = "terraform.io/builtin/terraform"

// Provider implements provider.Provider for OpenTofu.
type Provider struct {
	// Binary is the tofu executable (default: AETHER_TOFU_BIN or "tofu" on PATH).
	Binary string
	// Root is where workspaces and state live (default: AETHER_TOFU_ROOT or the OS temp dir).
	Root string
	// Timeout bounds one tofu command.
	Timeout time.Duration
	mu      sync.Map // workspace dir -> *sync.Mutex
}

// New returns a provider configured from the environment.
func New() *Provider {
	b := os.Getenv("AETHER_TOFU_BIN")
	if b == "" {
		b = "tofu"
	}
	root := os.Getenv("AETHER_TOFU_ROOT")
	if root == "" {
		root = filepath.Join(os.TempDir(), "aetherion-tofu")
	}
	return &Provider{Binary: b, Root: root, Timeout: 10 * time.Minute}
}

var (
	nameRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	fileRe     = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}\.tf(\.json)?$`)
	envRe      = regexp.MustCompile(`^[A-Z_][A-Za-z0-9_]{0,127}$`)
	varRe      = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]{0,63}$`)
	forbidden  = regexp.MustCompile(`(?m)provisioner\s+"(local-exec|remote-exec|file)"|data\s+"external"|"local-exec"|"external"\s*:`)
	lockRe     = regexp.MustCompile(`(?m)^provider "([^"]+)"`)
	providerRe = regexp.MustCompile(`^[a-z0-9.-]+/[a-z0-9_-]+/[a-z0-9_-]+$`)
)

type config struct {
	workspace string
	allowed   []string
	pluginDir string
	backend   string // "" (local state on the worker) or "pg"
}

// backendFile is the backend configuration the provider writes next to the module.
const backendFile = "aetherion_backend.tf.json"

var backendRe = regexp.MustCompile(`(?m)^\s*backend\s+"|"backend"\s*:`)

func parseConfig(m map[string]any) (config, error) {
	c := config{workspace: provider.StringParam(m, "workspace"), allowed: provider.StringListParam(m, "allowed_providers"), pluginDir: provider.StringParam(m, "plugin_dir"),
		backend: provider.StringParam(m, "state_backend")}
	var errs []error
	if c.backend != "" && c.backend != "local" && c.backend != "pg" {
		errs = append(errs, errors.New("state_backend must be local or pg"))
	}
	if c.backend == "local" {
		c.backend = ""
	}
	if !nameRe.MatchString(c.workspace) {
		errs = append(errs, errors.New("workspace must be a lowercase name (letters, digits, -)"))
	}
	for _, p := range c.allowed {
		if !providerRe.MatchString(p) {
			errs = append(errs, fmt.Errorf("allowed provider %q must be a full source address such as registry.opentofu.org/hashicorp/null", p))
		}
	}
	if c.pluginDir != "" && !filepath.IsAbs(c.pluginDir) {
		errs = append(errs, errors.New("plugin_dir must be an absolute path on the worker"))
	}
	return c, errors.Join(errs...)
}

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	return provider.Capabilities{
		Name: Name, DisplayName: "OpenTofu", Category: "infrastructure_as_code", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"OpenTofu 1.9"},
		Discover:       provider.SupportedWithLimits,
		Config: []provider.ParamSpec{
			{Name: "workspace", Type: "string", Required: true, Description: "Workspace name; state is kept per connection and workspace on the worker"},
			{Name: "allowed_providers", Type: "string_list", Description: "Provider source addresses modules may use (the builtin terraform provider is always allowed)"},
			{Name: "plugin_dir", Type: "string", Description: "Pre-installed provider plugins on the worker; when set, nothing is downloaded"},
			{Name: "state_backend", Type: "string", Default: "local", Enum: []string{"local", "pg"},
				Description: "local keeps state on one worker; pg keeps it in PostgreSQL (schema aetherion_<workspace>, locked with advisory locks) so any worker can plan, apply and verify. pg needs PG_CONN_STR in the secret."},
		},
		SecretHint: "Optional JSON object of environment variables for providers (for example cloud credentials, or PG_CONN_STR for the pg state backend); values never appear in plans, logs or evidence.",
		Operations: []provider.OperationSpec{
			{Name: "opentofu.apply", Title: "Plan and apply module", Support: provider.SupportedWithLimits, BaseRisk: "high",
				Description: "Runs tofu init and plan on an inline module and applies exactly the saved plan. Verification runs a fresh plan and requires no changes.",
				Idempotent:  true, PlanExact: true, Rollback: "apply the previous module version as a new change; deleted resources are recreated empty",
				Params: []provider.ParamSpec{{Name: "files", Type: "object", Required: true, Description: "Map of file name (*.tf or *.tf.json) to content"},
					{Name: "variables", Type: "object", Description: "Non-secret input variables"},
					{Name: "origin", Type: "string", Default: "trusted", Enum: []string{"trusted", "untrusted_pull_request"}, Description: "Where the module came from; untrusted pull requests may be planned but never applied"}},
				Limitations: []string{"with the default local state backend, state is local to the worker that owns the workspace (use state_backend pg with several workers)", "local-exec, remote-exec, file provisioners and the external data source are refused",
					"modules from registries or git are resolved by tofu init only from allowed providers; inline modules only"}},
			{Name: "opentofu.destroy", Title: "Destroy workspace resources", Support: provider.SupportedWithLimits, BaseRisk: "critical", Destructive: true,
				Description: "Plans and applies a destroy of every resource in the workspace state.", Idempotent: true, PlanExact: true,
				Rollback: "none: destroyed resources and their data are gone",
				Params:   []provider.ParamSpec{{Name: "files", Type: "object", Required: true}, {Name: "variables", Type: "object"}}},
		},
		Limitations: []string{
			"Discovery reports the resources in the workspace state; it does not read the real infrastructure.",
			"Requires the tofu binary on the worker (AETHER_TOFU_BIN).",
			"With local state, workspaces are serialized on one worker and running the same workspace on two workers is not coordinated; the pg state backend shares and locks state across workers.",
			"Tested with the builtin terraform provider and hashicorp/random from a filesystem mirror (scripts/tofu-provider-mirror.sh); providers needing cloud credentials are untested.",
		},
		CatalogIDs: []string{"CAP-INF-008", "CAP-INF-018", "CAP-INT-014", "CAP-INT-015"},
	}
}

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := parseConfig(m)
	return err
}

type module struct {
	files  map[string]string
	vars   map[string]string
	origin string
	hash   string
}

func parseModule(r provider.ChangeRequest) (module, error) {
	m := module{files: map[string]string{}, vars: map[string]string{}, origin: provider.StringParam(r.Params, "origin")}
	if m.origin == "" {
		m.origin = "trusted"
	}
	if m.origin != "trusted" && m.origin != "untrusted_pull_request" {
		return m, provider.Business("origin must be trusted or untrusted_pull_request")
	}
	fs, _ := r.Params["files"].(map[string]any)
	if len(fs) == 0 || len(fs) > 50 {
		return m, provider.Business("files must hold 1-50 module files")
	}
	total := 0
	names := make([]string, 0, len(fs))
	for name, v := range fs {
		s, ok := v.(string)
		if !ok || !fileRe.MatchString(name) {
			return m, provider.Business("file %q must be a *.tf or *.tf.json name with string content", name)
		}
		if loc := forbidden.FindString(s); loc != "" {
			return m, provider.Business("%s uses %q, which would run code on the worker: not allowed", name, strings.TrimSpace(loc))
		}
		if name == backendFile || backendRe.MatchString(s) {
			return m, provider.Business("%s declares a state backend: the connection's state_backend decides where state lives", name)
		}
		total += len(s)
		m.files[name] = s
		names = append(names, name)
	}
	if total > 1<<20 {
		return m, provider.Business("module is larger than 1 MiB")
	}
	vs, _ := r.Params["variables"].(map[string]any)
	for k, v := range vs {
		if !varRe.MatchString(k) {
			return m, provider.Business("variable name %q is not valid", k)
		}
		switch x := v.(type) {
		case string:
			m.vars[k] = x
		default:
			b, _ := json.Marshal(x)
			m.vars[k] = string(b)
		}
	}
	sort.Strings(names)
	h := sha256.New()
	for _, n := range names {
		fmt.Fprintf(h, "%s\x00%s\x00", n, m.files[n])
	}
	vk := make([]string, 0, len(m.vars))
	for k := range m.vars {
		vk = append(vk, k)
	}
	sort.Strings(vk)
	for _, k := range vk {
		fmt.Fprintf(h, "var:%s\x00%s\x00", k, m.vars[k])
	}
	fmt.Fprintf(h, "op:%s", r.Operation)
	m.hash = hex.EncodeToString(h.Sum(nil))
	return m, nil
}

type workspace struct {
	p      *Provider
	cfg    config
	dir    string
	env    []string
	secret []string // values to redact
}

func (p *Provider) open(conn provider.Connection) (*workspace, func(), error) {
	cfg, err := parseConfig(conn.Config)
	if err != nil {
		return nil, nil, provider.Permanent("invalid connection configuration", err)
	}
	if _, err := exec.LookPath(p.Binary); err != nil {
		return nil, nil, provider.WithCode(provider.Permanent("the tofu binary is not installed on this worker (AETHER_TOFU_BIN)", err), provider.CodeUnavailable)
	}
	conID := conn.ID
	if conID == "" || strings.ContainsAny(conID, "/\\.") {
		conID = "default"
	}
	dir := filepath.Join(p.Root, conID, cfg.workspace)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, provider.Transient("cannot create workspace", err)
	}
	mu, _ := p.mu.LoadOrStore(dir, &sync.Mutex{})
	mu.(*sync.Mutex).Lock()
	w := &workspace{p: p, cfg: cfg, dir: dir}
	// Minimal environment: no inherited credentials, proxies or tokens from the worker.
	w.env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "TF_IN_AUTOMATION=1", "TF_INPUT=0", "CHECKPOINT_DISABLE=1",
		"TF_CLI_CONFIG_FILE=" + filepath.Join(dir, ".tofurc")}
	if conn.Secret != "" {
		var env map[string]string
		if err := json.Unmarshal([]byte(conn.Secret), &env); err != nil {
			mu.(*sync.Mutex).Unlock()
			return nil, nil, provider.Permanent("the connection secret must be a JSON object of environment variables", nil)
		}
		for k, v := range env {
			if !envRe.MatchString(k) || slices.Contains([]string{"PATH", "HOME", "TF_CLI_CONFIG_FILE", "TF_PLUGIN_CACHE_DIR"}, k) {
				mu.(*sync.Mutex).Unlock()
				return nil, nil, provider.Permanent(fmt.Sprintf("secret variable %q is not allowed", k), nil)
			}
			w.env = append(w.env, k+"="+v)
			if len(v) >= 4 {
				w.secret = append(w.secret, v)
			}
		}
	}
	if cfg.backend == "pg" && !slices.ContainsFunc(w.env, func(e string) bool { return strings.HasPrefix(e, "PG_CONN_STR=") }) {
		mu.(*sync.Mutex).Unlock()
		return nil, nil, provider.WithCode(provider.Permanent("state_backend pg needs PG_CONN_STR in the connection secret", nil), provider.CodeAuth)
	}
	rc := ""
	if cfg.pluginDir != "" {
		rc = fmt.Sprintf("provider_installation {\n  filesystem_mirror {\n    path = %q\n  }\n}\n", cfg.pluginDir)
	}
	if err := os.WriteFile(filepath.Join(dir, ".tofurc"), []byte(rc), 0o600); err != nil {
		mu.(*sync.Mutex).Unlock()
		return nil, nil, provider.Transient("cannot write CLI config", err)
	}
	return w, func() { mu.(*sync.Mutex).Unlock() }, nil
}

func (w *workspace) redact(s string) string {
	for _, v := range w.secret {
		s = strings.ReplaceAll(s, v, "[REDACTED]")
	}
	return s
}

// tofu runs one command and returns stdout and the exit code.
func (w *workspace) tofu(ctx context.Context, args ...string) (string, int, error) {
	ctx, cancel := context.WithTimeout(ctx, w.p.Timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, w.p.Binary, args...)
	cmd.Dir, cmd.Env = w.dir, w.env
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	code := 0
	if err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			return "", -1, provider.Transient("tofu did not run", err)
		}
		code = ee.ExitCode()
	}
	if code != 0 && !(code == 2 && slices.Contains(args, "-detailed-exitcode")) {
		msg := w.redact(strings.TrimSpace(errb.String()))
		if len(msg) > 3000 {
			msg = msg[len(msg)-3000:]
		}
		return w.redact(out.String()), code, provider.Business("tofu %s failed: %s", args[0], msg)
	}
	return w.redact(out.String()), code, nil
}

// write replaces the module files in the workspace (state and lock files are kept).
func (w *workspace) write(m module) error {
	ents, _ := os.ReadDir(w.dir)
	for _, e := range ents {
		if fileRe.MatchString(e.Name()) {
			_ = os.Remove(filepath.Join(w.dir, e.Name()))
		}
	}
	for n, s := range m.files {
		if err := os.WriteFile(filepath.Join(w.dir, n), []byte(s), 0o600); err != nil {
			return provider.Transient("cannot write module", err)
		}
	}
	_ = os.Remove(filepath.Join(w.dir, backendFile))
	if w.cfg.backend == "pg" {
		b, _ := json.Marshal(map[string]any{"terraform": map[string]any{"backend": map[string]any{"pg": map[string]any{"schema_name": "aetherion_" + strings.ReplaceAll(w.cfg.workspace, "-", "_")}}}})
		if err := os.WriteFile(filepath.Join(w.dir, backendFile), b, 0o600); err != nil {
			return provider.Transient("cannot write the backend configuration", err)
		}
	}
	vars, _ := json.Marshal(m.vars)
	return os.WriteFile(filepath.Join(w.dir, "aetherion.auto.tfvars.json"), vars, 0o600)
}

type planJSON struct {
	ResourceChanges []struct {
		Address string `json:"address"`
		Type    string `json:"type"`
		Change  struct {
			Actions []string `json:"actions"`
		} `json:"change"`
	} `json:"resource_changes"`
	OutputChanges map[string]struct {
		Actions []string `json:"actions"`
	} `json:"output_changes"`
	Configuration struct {
		ProviderConfig map[string]struct {
			FullName string `json:"full_name"`
		} `json:"provider_config"`
	} `json:"configuration"`
}

// plan runs init and plan, saves the plan as plan-<hash>.bin and returns its JSON.
func (w *workspace) plan(ctx context.Context, m module, destroy bool) (*planJSON, string, error) {
	if err := w.write(m); err != nil {
		return nil, "", err
	}
	initArgs := []string{"init", "-input=false", "-no-color"}
	if w.cfg.pluginDir != "" {
		initArgs = append(initArgs, "-plugin-dir="+w.cfg.pluginDir)
	}
	if _, _, err := w.tofu(ctx, initArgs...); err != nil {
		return nil, "", err
	}
	// Check providers after download and before any provider plugin runs (plan runs them).
	if lock, err := os.ReadFile(filepath.Join(w.dir, ".terraform.lock.hcl")); err == nil {
		for _, m := range lockRe.FindAllStringSubmatch(string(lock), -1) {
			if !slices.Contains(w.cfg.allowed, m[1]) {
				return nil, "", provider.Business("provider %s is not in the connection's allowed_providers", m[1])
			}
		}
	}
	file := "plan-" + m.hash[:16] + ".bin"
	args := []string{"plan", "-input=false", "-no-color", "-lock-timeout=30s", "-out=" + file}
	if destroy {
		args = append(args, "-destroy")
	}
	if _, _, err := w.tofu(ctx, args...); err != nil {
		return nil, "", err
	}
	js, _, err := w.tofu(ctx, "show", "-json", "-no-color", file)
	if err != nil {
		return nil, "", err
	}
	var pj planJSON
	if err := json.Unmarshal([]byte(js), &pj); err != nil {
		return nil, "", provider.Transient("unreadable plan JSON", err)
	}
	for _, pc := range pj.Configuration.ProviderConfig {
		fn := strings.TrimPrefix(pc.FullName, "registry.terraform.io/")
		if pc.FullName == BuiltinProvider || fn == BuiltinProvider {
			continue
		}
		if !slices.Contains(w.cfg.allowed, pc.FullName) {
			_ = os.Remove(filepath.Join(w.dir, file))
			return nil, "", provider.Business("provider %s is not in the connection's allowed_providers", pc.FullName)
		}
	}
	return &pj, file, nil
}

func summarize(pj *planJSON, host string) ([]provider.PlannedChange, map[string]int) {
	var out []provider.PlannedChange
	counts := map[string]int{}
	for _, rc := range pj.ResourceChanges {
		a := strings.Join(rc.Change.Actions, ",")
		act := map[string]string{"no-op": "noop", "create": "create", "update": "update", "delete": "delete", "read": "noop",
			"delete,create": "replace", "create,delete": "replace"}[a]
		if act == "" {
			act = a
		}
		counts[act]++
		out = append(out, provider.PlannedChange{Action: act, Type: "tofu." + rc.Type, ProviderRef: host + "#" + rc.Address})
	}
	return out, counts
}

// Plan runs init and plan and reports the resource changes exactly.
func (p *Provider) Plan(ctx context.Context, conn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	if r.Operation != "opentofu.apply" && r.Operation != "opentofu.destroy" {
		return nil, provider.Business("unknown operation %q", r.Operation)
	}
	m, err := parseModule(r)
	if err != nil {
		return nil, err
	}
	w, done, err := p.open(conn)
	if err != nil {
		return nil, err
	}
	defer done()
	pj, _, err := w.plan(ctx, m, r.Operation == "opentofu.destroy")
	if err != nil {
		return nil, err
	}
	ref := "tofu://" + conn.ID + "/" + w.cfg.workspace
	changes, counts := summarize(pj, ref)
	pl := &provider.Plan{Exact: true, TargetRef: ref, Changes: changes,
		Facts: map[string]any{"module_sha256": m.hash, "summary": counts, "origin": m.origin}}
	pl.Noop = counts["create"]+counts["update"]+counts["delete"]+counts["replace"] == 0
	pl.Statements = []string{"tofu init", "tofu plan -out (saved; apply uses exactly this plan)"}
	if counts["delete"]+counts["replace"] > 0 {
		pl.Warnings = append(pl.Warnings, fmt.Sprintf("%d resources are deleted or replaced", counts["delete"]+counts["replace"]))
	}
	if m.origin == "untrusted_pull_request" {
		pl.Warnings = append(pl.Warnings, "this module comes from an untrusted pull request: it can be planned but will not be applied")
	}
	return pl, nil
}

// Apply applies the saved plan; it refuses untrusted origins.
func (p *Provider) Apply(ctx context.Context, conn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	m, err := parseModule(r)
	if err != nil {
		return nil, err
	}
	if m.origin == "untrusted_pull_request" {
		return nil, provider.Business("changes from untrusted pull requests are never applied: merge to a trusted branch first")
	}
	w, done, err := p.open(conn)
	if err != nil {
		return nil, err
	}
	defer done()
	file := "plan-" + m.hash[:16] + ".bin"
	out := &provider.ApplyResult{}
	if _, err := os.Stat(filepath.Join(w.dir, file)); err != nil {
		// Another worker planned it; plan again here (the result is still verified independently).
		if _, file, err = w.plan(ctx, m, r.Operation == "opentofu.destroy"); err != nil {
			return nil, err
		}
		out.Output = append(out.Output, "the saved plan was not on this worker; planned again before applying")
	} else if err := w.write(m); err != nil {
		return nil, err
	}
	// tofu refuses a saved plan whose state changed since planning ("stale plan").
	stdout, _, err := w.tofu(ctx, "apply", "-input=false", "-no-color", "-lock-timeout=30s", file)
	_ = os.Remove(filepath.Join(w.dir, file))
	if err != nil {
		return nil, err
	}
	out.Applied = true
	for _, l := range strings.Split(stdout, "\n") {
		if strings.Contains(l, "Apply complete!") || strings.Contains(l, "Destroy complete!") {
			out.Output = append(out.Output, strings.TrimSpace(l))
		}
	}
	return out, nil
}

// Verify runs a fresh plan; no remaining changes means the infrastructure matches the module.
func (p *Provider) Verify(ctx context.Context, conn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	m, err := parseModule(r)
	if err != nil {
		return nil, err
	}
	w, done, err := p.open(conn)
	if err != nil {
		return nil, err
	}
	defer done()
	if err := w.write(m); err != nil {
		return nil, err
	}
	args := []string{"plan", "-input=false", "-no-color", "-lock-timeout=30s", "-detailed-exitcode", "-refresh=true"}
	if r.Operation == "opentofu.destroy" {
		args = append(args, "-destroy")
	}
	out, code, err := w.tofu(ctx, args...)
	if err != nil {
		return nil, err
	}
	if r.Operation == "opentofu.destroy" {
		st, _, err := w.tofu(ctx, "state", "list")
		if err != nil {
			return nil, err
		}
		left := strings.Fields(st)
		ok := len(left) == 0
		return verdict(ok, "workspace state is empty", fmt.Sprintf("%d resources remain in state", len(left))), nil
	}
	if code == 0 {
		return verdict(true, "fresh plan has no changes", "tofu plan -detailed-exitcode exited 0 after refreshing state"), nil
	}
	detail := "tofu plan still has changes"
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "Plan:") {
			detail += ": " + strings.TrimSpace(l)
		}
	}
	return verdict(false, "fresh plan has no changes", detail), nil
}

func verdict(ok bool, name, detail string) *provider.VerifyResult {
	out := provider.Verified
	if !ok {
		out = provider.VerifyFailed
	}
	return &provider.VerifyResult{Outcome: out, Checks: []provider.Check{{Name: name, Passed: ok, Detail: detail}}}
}

// Health checks that tofu runs.
func (p *Provider) Health(ctx context.Context, conn provider.Connection) error {
	w, done, err := p.open(conn)
	if err != nil {
		return err
	}
	defer done()
	_, _, err = w.tofu(ctx, "version")
	return err
}

// Discover lists the resources recorded in the workspace state.
func (p *Provider) Discover(ctx context.Context, conn provider.Connection) (*provider.Observation, error) {
	w, done, err := p.open(conn)
	if err != nil {
		return nil, err
	}
	defer done()
	ref := "tofu://" + conn.ID + "/" + w.cfg.workspace
	o := &provider.Observation{ObservedAt: time.Now().UTC(), Coverage: map[string]any{"source": "workspace state (not the real infrastructure)"}}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "tofu.workspace", Name: w.cfg.workspace, ProviderRef: ref, Attrs: map[string]any{"workspace": w.cfg.workspace}})
	if w.cfg.backend == "pg" {
		// Shared state: this worker may never have seen the module, so configure the backend
		// alone and read the state from PostgreSQL.
		if err := w.write(module{vars: map[string]string{}}); err != nil {
			return nil, err
		}
		args := []string{"init", "-input=false", "-no-color", "-backend=true"}
		if w.cfg.pluginDir != "" {
			args = append(args, "-plugin-dir="+w.cfg.pluginDir)
		}
		if _, _, err := w.tofu(ctx, args...); err != nil {
			return nil, err
		}
		o.Coverage["state_backend"] = "pg"
	} else if _, err := os.Stat(filepath.Join(w.dir, "terraform.tfstate")); err != nil {
		o.Warnings = append(o.Warnings, "no state yet")
		return o, nil
	}
	js, _, err := w.tofu(ctx, "show", "-json", "-no-color")
	if err != nil {
		return nil, err
	}
	var st struct {
		Values struct {
			RootModule struct {
				Resources []struct {
					Address, Type, Name, Mode string
					ProviderName              string `json:"provider_name"`
				} `json:"resources"`
			} `json:"root_module"`
		} `json:"values"`
	}
	if err := json.Unmarshal([]byte(js), &st); err != nil {
		return nil, provider.Transient("unreadable state JSON", err)
	}
	for _, rs := range st.Values.RootModule.Resources {
		if rs.Mode != "managed" {
			continue
		}
		rref := ref + "#" + rs.Address
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "tofu.resource", Name: rs.Address, ProviderRef: rref,
			Attrs: map[string]any{"resource_type": rs.Type, "provider": rs.ProviderName}})
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: ref, DstRef: rref, Type: "manages", Method: provider.MethodDeclared, Confidence: 1})
	}
	return o, nil
}
