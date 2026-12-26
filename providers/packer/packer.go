// Package packer builds machine and container images with HashiCorp Packer in the
// execution plane (CAP-INT-017). Templates are inline HCL. Plugins come only from a
// pre-installed plugin directory and an allowlist, so builds never download code; template
// features that read or run things on the worker itself are refused. The Docker builder is
// the tested one: its shell provisioners run inside the build container.
package packer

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
const Name = "packer"

// Provider implements provider.Provider for Packer.
type Provider struct {
	// Binary is the packer executable (default: AETHER_PACKER_BIN or "packer" on PATH).
	Binary string
	// Root holds build directories and build records (default: AETHER_PACKER_ROOT or the OS temp dir).
	Root    string
	Timeout time.Duration
	mu      sync.Map
}

// New returns a provider configured from the environment.
func New() *Provider {
	b := os.Getenv("AETHER_PACKER_BIN")
	if b == "" {
		b = "packer"
	}
	root := os.Getenv("AETHER_PACKER_ROOT")
	if root == "" {
		root = filepath.Join(os.TempDir(), "aetherion-packer")
	}
	return &Provider{Binary: b, Root: root, Timeout: 30 * time.Minute}
}

var (
	nameRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	connRe    = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)
	fileRe    = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}\.pkr\.hcl$`)
	varRe     = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]{0,63}$`)
	envRe     = regexp.MustCompile(`^[A-Z_][A-Za-z0-9_]{0,127}$`)
	imageRe   = regexp.MustCompile(`^[a-z0-9]+([._/-][a-z0-9]+)*(:[A-Za-z0-9_.-]{1,128})?$`)
	pluginRe  = regexp.MustCompile(`^github\.com/[a-z0-9-]+/[a-z0-9-]+$`)
	blockRe   = regexp.MustCompile(`(?m)\b(source|provisioner|post-processor|data)\s+"([a-z0-9-]+)"`)
	pluginSrc = regexp.MustCompile(`source\s*=\s*"([^"]+)"`)
	// Functions and blocks that read, write or run on the worker rather than in the build.
	localFns = regexp.MustCompile(`\b(file|templatefile|fileset|filebase64|pathexpand|abspath)\s*\(`)
	artifact = regexp.MustCompile(`(?m)^\d+,[^,]*,artifact,\d+,id,(.+)$`)
)

// Allowed template blocks: everything else is refused.
var (
	allowedSources        = []string{"docker"}
	allowedProvisioners   = []string{"shell"}
	allowedPostProcessors = []string{"docker-tag"}
)

type config struct {
	pluginDir  string
	dockerHost string
	plugins    []string
}

func parseConfig(m map[string]any) (config, error) {
	c := config{pluginDir: provider.StringParam(m, "plugin_dir"), dockerHost: provider.StringParam(m, "docker_host"), plugins: provider.StringListParam(m, "allowed_plugins")}
	var errs []error
	if c.pluginDir == "" || !filepath.IsAbs(c.pluginDir) {
		errs = append(errs, errors.New("plugin_dir must be an absolute path on the worker (plugins are never downloaded)"))
	}
	if c.dockerHost != "" && !strings.HasPrefix(c.dockerHost, "unix:///") && !strings.HasPrefix(c.dockerHost, "tcp://") {
		errs = append(errs, errors.New("docker_host must be unix:///path or tcp://host:port"))
	}
	for _, p := range c.plugins {
		if !pluginRe.MatchString(p) {
			errs = append(errs, fmt.Errorf("allowed plugin %q must look like github.com/hashicorp/docker", p))
		}
	}
	return c, errors.Join(errs...)
}

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	return provider.Capabilities{
		Name: Name, DisplayName: "Packer", Category: "infrastructure_as_code", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"Packer 1.16 with packer-plugin-docker 1.1"}, Discover: provider.SupportedWithLimits,
		Config: []provider.ParamSpec{
			{Name: "plugin_dir", Type: "string", Required: true, Description: "PACKER_PLUGIN_PATH on the worker with pre-installed plugins (scripts/packer-plugin-mirror.sh)"},
			{Name: "allowed_plugins", Type: "string_list", Description: "Plugin sources templates may require, such as github.com/hashicorp/docker"},
			{Name: "docker_host", Type: "string", Description: "Docker Engine for the docker builder (default: the worker's)"},
		},
		SecretHint: "Optional JSON object of environment variables for builders; values never appear in plans, logs or evidence.",
		Operations: []provider.OperationSpec{
			{Name: "packer.build", Title: "Build an image", Support: provider.SupportedWithLimits, BaseRisk: "medium", Idempotent: true, PlanExact: false,
				Description: "Validates an inline Packer template, then builds it; verification checks that the image the build reported exists with that ID.",
				Rollback:    "keep using the previous image tag; built images are not deleted",
				Params: []provider.ParamSpec{{Name: "name", Type: "string", Required: true, Description: "Build name; one build directory and record per connection and name"},
					{Name: "files", Type: "object", Required: true, Description: "Map of *.pkr.hcl file name to content"},
					{Name: "variables", Type: "object", Description: "Non-secret template variables"},
					{Name: "image", Type: "string", Required: true, Description: "The repository:tag the template's docker-tag post-processor produces"}},
				Limitations: []string{"sources: docker; provisioners: shell (runs inside the build container); post-processors: docker-tag",
					"file(), templatefile() and other functions that read the worker's files are refused; data sources are refused",
					"a build cannot be dry-run: the plan validates the template and reports whether the same template already built the image"}},
		},
		Limitations: []string{"Requires the packer binary (AETHER_PACKER_BIN) and, for the docker builder, the docker CLI on the worker.",
			"Only the Docker builder is tested; cloud and VM builders are refused until tested.", "Pushing images to registries is not supported here; use the registry sync.",
			"Build records and images live on the worker and its Docker Engine. With several workers, give Packer connections one worker or a shared Docker host and AETHER_PACKER_ROOT; otherwise verification on another worker fails (and says why)."},
		CatalogIDs: []string{"CAP-INT-017"},
	}
}

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error { _, err := parseConfig(m); return err }

type build struct {
	name, image string
	files       map[string]string
	vars        map[string]string
	hash        string
}

func parseBuild(r provider.ChangeRequest, cfg config) (*build, error) {
	b := &build{name: provider.StringParam(r.Params, "name"), image: provider.StringParam(r.Params, "image"), files: map[string]string{}, vars: map[string]string{}}
	if !nameRe.MatchString(b.name) {
		return nil, provider.Business("name must be a lowercase identifier")
	}
	if !imageRe.MatchString(b.image) || !strings.Contains(b.image, ":") {
		return nil, provider.Business("image must be repository:tag")
	}
	files, _ := r.Params["files"].(map[string]any)
	if len(files) == 0 || len(files) > 20 {
		return nil, provider.Business("files must hold 1-20 *.pkr.hcl files")
	}
	names := make([]string, 0, len(files))
	for n, v := range files {
		s, ok := v.(string)
		if !fileRe.MatchString(n) || !ok || len(s) > 256<<10 {
			return nil, provider.Business("file %q: names must be *.pkr.hcl and contents text up to 256 KiB", n)
		}
		b.files[n] = s
		names = append(names, n)
	}
	sort.Strings(names)
	if vars, ok := r.Params["variables"].(map[string]any); ok {
		for k, v := range vars {
			if !varRe.MatchString(k) {
				return nil, provider.Business("invalid variable name %q", k)
			}
			b.vars[k] = fmt.Sprint(v)
		}
	}
	for _, n := range names {
		src := b.files[n]
		if m := localFns.FindString(src); m != "" {
			return nil, provider.Business("%s uses %s, which reads the worker's files: not allowed", n, strings.TrimSpace(strings.TrimSuffix(m, "(")))
		}
		for _, m := range blockRe.FindAllStringSubmatch(src, -1) {
			kind, typ := m[1], m[2]
			ok := map[string][]string{"source": allowedSources, "provisioner": allowedProvisioners, "post-processor": allowedPostProcessors}[kind]
			if kind == "data" || !slices.Contains(ok, typ) {
				return nil, provider.Business("%s %q is not allowed (sources: %v, provisioners: %v, post-processors: %v; no data sources)", kind, typ, allowedSources, allowedProvisioners, allowedPostProcessors)
			}
		}
		for _, m := range pluginSrc.FindAllStringSubmatch(src, -1) {
			if strings.HasPrefix(m[1], "github.com/") && !slices.Contains(cfg.plugins, m[1]) {
				return nil, provider.Business("plugin %s is not in the connection's allowed_plugins", m[1])
			}
		}
	}
	h := sha256.New()
	for _, n := range names {
		fmt.Fprintf(h, "%s\x00%s\x00", n, b.files[n])
	}
	keys := make([]string, 0, len(b.vars))
	for k := range b.vars {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(h, "var %s=%s\x00", k, b.vars[k])
	}
	fmt.Fprintf(h, "image %s", b.image)
	b.hash = hex.EncodeToString(h.Sum(nil))
	return b, nil
}

type record struct {
	Hash    string    `json:"hash"`
	Image   string    `json:"image"`
	ImageID string    `json:"image_id"`
	BuiltAt time.Time `json:"built_at"`
}

type session struct {
	p       *Provider
	cfg     config
	dir     string
	env     []string
	secrets []string
}

func (p *Provider) open(conn provider.Connection, name string) (*session, func(), error) {
	cfg, err := parseConfig(conn.Config)
	if err != nil {
		return nil, nil, provider.Permanent("invalid connection configuration", err)
	}
	if !connRe.MatchString(conn.ID) {
		return nil, nil, provider.Permanent("invalid connection id", nil)
	}
	dir := filepath.Join(p.Root, conn.ID, name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, provider.Transient("build directory", err)
	}
	mu, _ := p.mu.LoadOrStore(dir, &sync.Mutex{})
	mu.(*sync.Mutex).Lock()
	s := &session{p: p, cfg: cfg, dir: dir}
	// A minimal environment: no worker credentials, proxies or cloud variables leak in.
	s.env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "TMPDIR=" + dir, "CHECKPOINT_DISABLE=1", "PACKER_NO_COLOR=1",
		"PACKER_PLUGIN_PATH=" + cfg.pluginDir, "PACKER_CACHE_DIR=" + filepath.Join(dir, ".cache"), "PACKER_CONFIG_DIR=" + filepath.Join(dir, ".packer.d")}
	if cfg.dockerHost != "" {
		s.env = append(s.env, "DOCKER_HOST="+cfg.dockerHost)
	}
	if conn.Secret != "" {
		var m map[string]string
		if err := json.Unmarshal([]byte(conn.Secret), &m); err != nil {
			mu.(*sync.Mutex).Unlock()
			return nil, nil, provider.Permanent("secret must be a JSON object of environment variables", nil)
		}
		for k, v := range m {
			if !envRe.MatchString(k) || strings.HasPrefix(k, "PACKER_") || k == "PATH" || k == "HOME" || k == "DOCKER_HOST" {
				mu.(*sync.Mutex).Unlock()
				return nil, nil, provider.Permanent(fmt.Sprintf("secret variable %q is not allowed", k), nil)
			}
			s.env = append(s.env, k+"="+v)
			if len(v) >= 4 {
				s.secrets = append(s.secrets, v)
			}
		}
	}
	return s, func() { mu.(*sync.Mutex).Unlock() }, nil
}

func (s *session) redact(t string) string {
	for _, v := range s.secrets {
		t = strings.ReplaceAll(t, v, "[redacted]")
	}
	return t
}

func (s *session) run(ctx context.Context, bin string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, s.p.Timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir, cmd.Env = s.dir, s.env
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	if err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			return "", provider.Transient(filepath.Base(bin)+" did not run", err)
		}
		msg := s.redact(strings.TrimSpace(errb.String() + "\n" + out.String()))
		if len(msg) > 3000 {
			msg = msg[len(msg)-3000:]
		}
		return s.redact(out.String()), provider.Business("%s %s failed: %s", filepath.Base(bin), args[0], msg)
	}
	return s.redact(out.String()), nil
}

// write lays out the template and variables, replacing earlier files.
func (s *session) write(b *build) error {
	old, _ := filepath.Glob(filepath.Join(s.dir, "*.pkr.hcl"))
	for _, f := range old {
		_ = os.Remove(f)
	}
	for n, c := range b.files {
		if err := os.WriteFile(filepath.Join(s.dir, n), []byte(c), 0o600); err != nil {
			return provider.Transient("write template", err)
		}
	}
	vars, _ := json.Marshal(b.vars)
	return os.WriteFile(filepath.Join(s.dir, "vars.auto.pkrvars.json"), vars, 0o600)
}

func (s *session) record() (*record, error) {
	data, err := os.ReadFile(filepath.Join(s.dir, "build.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var r record
	return &r, json.Unmarshal(data, &r)
}

// imageID asks the Docker Engine for an image's ID ("" when absent).
func (s *session) imageID(ctx context.Context, ref string) string {
	out, err := s.run(ctx, "docker", "image", "inspect", "--format", "{{.Id}}", ref)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}

// Health checks the packer binary and the plugin directory.
func (p *Provider) Health(ctx context.Context, conn provider.Connection) error {
	s, done, err := p.open(conn, "health")
	if err != nil {
		return err
	}
	defer done()
	if _, err := os.Stat(s.cfg.pluginDir); err != nil {
		return provider.Permanent("plugin_dir is not readable on this worker", err)
	}
	_, err = s.run(ctx, p.Binary, "version")
	return err
}

// Plan validates the template and reports whether this exact build already produced the image.
func (p *Provider) Plan(ctx context.Context, conn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	if r.Operation != "packer.build" {
		return nil, provider.Permanent("unsupported operation", nil)
	}
	cfg, err := parseConfig(conn.Config)
	if err != nil {
		return nil, provider.Permanent("invalid connection configuration", err)
	}
	b, err := parseBuild(r, cfg)
	if err != nil {
		return nil, err
	}
	s, done, err := p.open(conn, b.name)
	if err != nil {
		return nil, err
	}
	defer done()
	if err := s.write(b); err != nil {
		return nil, err
	}
	if _, err := s.run(ctx, p.Binary, "init", "."); err != nil {
		return nil, err
	}
	if _, err := s.run(ctx, p.Binary, "validate", "."); err != nil {
		return nil, err
	}
	ref := "packer://" + conn.ID + "/" + b.name
	plan := &provider.Plan{Exact: false, TargetRef: ref, Facts: map[string]any{"template_sha256": b.hash, "image": b.image}}
	if rec, _ := s.record(); rec != nil && rec.Hash == b.hash && rec.ImageID != "" && s.imageID(ctx, b.image) == rec.ImageID {
		plan.Noop = true
		plan.Changes = []provider.PlannedChange{{Action: "noop", Type: "packer.image", ProviderRef: ref, Detail: "this template already built " + b.image + " (" + rec.ImageID + ")"}}
		return plan, nil
	}
	plan.Statements = []string{"packer init .", "packer build -machine-readable ."}
	plan.Changes = []provider.PlannedChange{{Action: "create", Type: "packer.image", ProviderRef: ref, Detail: b.image}}
	plan.Warnings = append(plan.Warnings, "a build cannot be dry-run: provisioners run only when the build does")
	return plan, nil
}

// Apply builds the image and records the artifact the build reported.
func (p *Provider) Apply(ctx context.Context, conn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	plan, err := p.Plan(ctx, conn, r)
	if err != nil {
		return nil, err
	}
	if plan.Noop {
		return &provider.ApplyResult{Applied: false, Output: []string{"no-op: image already built from this template"}}, nil
	}
	cfg, _ := parseConfig(conn.Config)
	b, _ := parseBuild(r, cfg)
	s, done, err := p.open(conn, b.name)
	if err != nil {
		return nil, err
	}
	defer done()
	out, err := s.run(ctx, p.Binary, "build", "-machine-readable", "-color=false", ".")
	if err != nil {
		return nil, err
	}
	ids := artifact.FindAllStringSubmatch(out, -1)
	if len(ids) == 0 {
		return nil, provider.Business("packer reported no artifact")
	}
	id := strings.TrimSpace(ids[len(ids)-1][1])
	if strings.HasPrefix(id, b.image) || !strings.HasPrefix(id, "sha256:") {
		// docker-tag reports the tag; the builder's artifact carries the image ID.
		for _, m := range ids {
			if v := strings.TrimSpace(m[1]); strings.HasPrefix(v, "sha256:") {
				id = v
			}
		}
	}
	rec := record{Hash: b.hash, Image: b.image, ImageID: id, BuiltAt: time.Now().UTC()}
	data, _ := json.Marshal(rec)
	if err := os.WriteFile(filepath.Join(s.dir, "build.json"), data, 0o600); err != nil {
		return nil, provider.Transient("record build", err)
	}
	return &provider.ApplyResult{Applied: true, Output: []string{"built " + b.image + " " + id}}, nil
}

// Verify checks, through the Docker Engine, that the tag points at the image the build reported.
func (p *Provider) Verify(ctx context.Context, conn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	cfg, err := parseConfig(conn.Config)
	if err != nil {
		return nil, provider.Permanent("invalid connection configuration", err)
	}
	b, err := parseBuild(r, cfg)
	if err != nil {
		return nil, err
	}
	s, done, err := p.open(conn, b.name)
	if err != nil {
		return nil, err
	}
	defer done()
	rec, err := s.record()
	if err != nil || rec == nil {
		return &provider.VerifyResult{Outcome: provider.VerifyFailed, Checks: []provider.Check{{Name: "build record exists", Passed: false,
			Detail: "no build record on this worker: the build may have run on another worker (see the provider's limitations)"}}}, nil
	}
	got := s.imageID(ctx, b.image)
	v := &provider.VerifyResult{Checks: []provider.Check{
		{Name: "the record is for this template", Passed: rec.Hash == b.hash, Detail: rec.Hash},
		{Name: b.image + " exists in the Docker Engine", Passed: got != "", Detail: got},
		{Name: "its ID is the one the build reported", Passed: got != "" && got == rec.ImageID, Detail: rec.ImageID},
	}}
	v.Outcome = provider.Verified
	for _, c := range v.Checks {
		if !c.Passed {
			v.Outcome = provider.VerifyFailed
		}
	}
	return v, nil
}

// Discover lists the builds recorded for the connection.
func (p *Provider) Discover(ctx context.Context, conn provider.Connection) (*provider.Observation, error) {
	if _, err := parseConfig(conn.Config); err != nil {
		return nil, provider.Permanent("invalid connection configuration", err)
	}
	o := &provider.Observation{ObservedAt: time.Now().UTC(), Coverage: map[string]any{"source": "build records on this worker"}}
	dirs, _ := filepath.Glob(filepath.Join(p.Root, conn.ID, "*", "build.json"))
	for _, f := range dirs {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var rec record
		if json.Unmarshal(data, &rec) != nil {
			continue
		}
		name := filepath.Base(filepath.Dir(f))
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "packer.image", Name: name, ProviderRef: "packer://" + conn.ID + "/" + name,
			Attrs: map[string]any{"image": rec.Image, "image_id": rec.ImageID, "template_sha256": rec.Hash, "built_at": rec.BuiltAt}})
	}
	return o, nil
}
