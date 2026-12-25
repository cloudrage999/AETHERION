// Package restic is the first-party restic provider. It discovers a restic repository and its
// snapshots, checks repository integrity, proves a snapshot restores (into a scratch directory
// on the worker that is always removed), and applies retention with an exact plan: the snapshot
// ids a retention policy would remove are listed before anything is forgotten.
//
// restic runs as a separate binary on the worker (AETHER_RESTIC_BIN) with a minimal
// environment: the repository password and storage credentials come from the connection secret
// and are never written to disk or returned in output.
package restic

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
)

// Name is the provider identifier.
const Name = "restic"

// Provider implements provider.Provider for restic repositories.
type Provider struct {
	Binary  string
	Timeout time.Duration
}

// New returns a provider using AETHER_RESTIC_BIN (default "restic").
func New() *Provider {
	b := os.Getenv("AETHER_RESTIC_BIN")
	if b == "" {
		b = "restic"
	}
	return &Provider{Binary: b, Timeout: 30 * time.Minute}
}

var (
	repoRe = regexp.MustCompile(`^(s3:https?://|sftp:|rest:https?://|b2:|azure:|gs:|/)[^\s]{1,500}$`)
	idRe   = regexp.MustCompile(`^[a-f0-9]{8,64}$`)
	tagRe  = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)
	subRe  = regexp.MustCompile(`^([0-9]{1,2}(\.[0-9]+)?%|[0-9]+/[0-9]+)$`)
)

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	keep := []provider.ParamSpec{{Name: "keep_last", Type: "int"}, {Name: "keep_daily", Type: "int"}, {Name: "keep_weekly", Type: "int"},
		{Name: "keep_monthly", Type: "int"}, {Name: "keep_yearly", Type: "int"}, {Name: "tag", Type: "string", Description: "Only snapshots with this tag"},
		{Name: "host", Type: "string", Description: "Only snapshots from this host"}, {Name: "prune", Type: "bool", Default: false, Description: "Also prune unreferenced data"}}
	return provider.Capabilities{
		Name: Name, DisplayName: "restic", Category: "backup", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"restic 0.17"}, Discover: provider.Supported,
		Config: []provider.ParamSpec{{Name: "repository", Type: "string", Required: true, Description: "restic repository URL: s3:, sftp:, rest:, b2:, azure:, gs: or an absolute path on the worker"},
			{Name: "access_key", Type: "string", Description: "S3 access key id (the secret key goes in the secret)"},
			{Name: "allow_local_repository", Type: "bool", Default: false, Description: "Allow a repository on the worker's own file system"}},
		SecretHint: `The repository password, or {"password": ..., "secret_key": ...} for S3 repositories.`,
		Operations: []provider.OperationSpec{
			{Name: "restic.check", Title: "Check repository integrity", Support: provider.Supported, BaseRisk: "low", Idempotent: true, PlanExact: true,
				Description: "Runs restic check, optionally reading a subset of pack data (for example 5% or 1/10). Read-only.",
				Rollback:    "not needed: read-only", Params: []provider.ParamSpec{{Name: "read_data_subset", Type: "string"}}},
			{Name: "restic.restore_test", Title: "Prove a snapshot restores", Support: provider.Supported, BaseRisk: "low", Idempotent: true, PlanExact: true,
				Description: "Restores a snapshot (default: the latest) into a scratch directory on the worker with --verify, counts files and bytes against the snapshot, and always removes the scratch directory. The repository is not changed.",
				Rollback:    "not needed: the repository is not changed", Params: []provider.ParamSpec{{Name: "snapshot", Type: "string", Description: "Snapshot id; latest when empty"}, {Name: "max_bytes", Type: "int", Default: 1 << 30}}},
			{Name: "restic.forget", Title: "Apply retention", Support: provider.Supported, BaseRisk: "high", Destructive: true, PlanExact: true,
				Description: "Evaluates a retention policy with restic forget --dry-run and lists the snapshots it would remove; apply forgets exactly those ids (and prunes when asked). A policy that would remove every snapshot in a group is refused.",
				Rollback:    "none: forgotten snapshots cannot be recovered once pruned", Params: keep},
		},
		Limitations: []string{"Snapshots are created by restic itself (or a backup job); AETHERION does not run restic backup.",
			"Restore tests run on the worker and are bounded by max_bytes.", "Kopia is not supported.", "Locks left by crashed clients are reported, not removed."},
		CatalogIDs: []string{"CAP-INT-098"},
	}
}

type config struct {
	repo, accessKey string
	local           bool
}

func parseConfig(m map[string]any) (config, error) {
	c := config{repo: provider.StringParam(m, "repository"), accessKey: provider.StringParam(m, "access_key"), local: provider.BoolParam(m, "allow_local_repository", false)}
	if !repoRe.MatchString(c.repo) {
		return c, provider.Business("repository must be an s3:, sftp:, rest:, b2:, azure: or gs: URL or an absolute path")
	}
	if strings.HasPrefix(c.repo, "/") {
		if !c.local {
			return c, provider.Business("a repository on the worker's file system needs allow_local_repository")
		}
		if filepath.Clean(c.repo) != c.repo {
			return c, provider.Business("repository path must be clean")
		}
	}
	return c, nil
}

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := parseConfig(m)
	return err
}

type runner struct {
	p      *Provider
	cfg    config
	env    []string
	secret []string
}

func (p *Provider) open(cn provider.Connection) (*runner, error) {
	cfg, err := parseConfig(cn.Config)
	if err != nil {
		return nil, err
	}
	if _, err := exec.LookPath(p.Binary); err != nil {
		return nil, provider.WithCode(provider.Permanent("the restic binary is not installed on this worker (AETHER_RESTIC_BIN)", err), provider.CodeUnavailable)
	}
	pass, secretKey := cn.Secret, ""
	if strings.HasPrefix(strings.TrimSpace(cn.Secret), "{") {
		var s struct {
			Password  string `json:"password"`
			SecretKey string `json:"secret_key"`
		}
		if err := json.Unmarshal([]byte(cn.Secret), &s); err != nil {
			return nil, provider.WithCode(provider.Permanent(`the secret must be the password or {"password": ..., "secret_key": ...}`, nil), provider.CodeAuth)
		}
		pass, secretKey = s.Password, s.SecretKey
	}
	if pass == "" {
		return nil, provider.WithCode(provider.Permanent("the repository password is missing", nil), provider.CodeAuth)
	}
	// Minimal environment: nothing inherited from the worker but PATH and a throwaway HOME.
	r := &runner{p: p, cfg: cfg, env: []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.TempDir(), "RESTIC_REPOSITORY=" + cfg.repo,
		"RESTIC_PASSWORD=" + pass, "RESTIC_PROGRESS_FPS=0.0001"}}
	r.secret = append(r.secret, pass)
	if cfg.accessKey != "" {
		r.env = append(r.env, "AWS_ACCESS_KEY_ID="+cfg.accessKey, "AWS_SECRET_ACCESS_KEY="+secretKey)
		if secretKey != "" {
			r.secret = append(r.secret, secretKey)
		}
	}
	return r, nil
}

func (r *runner) redact(s string) string {
	for _, v := range r.secret {
		if len(v) >= 3 {
			s = strings.ReplaceAll(s, v, "[REDACTED]")
		}
	}
	return s
}

// run executes restic with --no-cache and returns stdout.
func (r *runner) run(ctx context.Context, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, r.p.Timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, r.p.Binary, append([]string{"--no-cache"}, args...)...)
	cmd.Env, cmd.Dir = r.env, os.TempDir()
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	if err == nil {
		return out.Bytes(), nil
	}
	var ee *exec.ExitError
	if !errors.As(err, &ee) {
		return nil, provider.Transient("restic did not run", err)
	}
	msg := r.redact(strings.TrimSpace(errb.String()))
	if len(msg) > 2000 {
		msg = msg[len(msg)-2000:]
	}
	switch ee.ExitCode() {
	case 10:
		return nil, provider.WithCode(provider.Permanent("repository does not exist: "+msg, nil), provider.CodeNotFound)
	case 11:
		return nil, provider.WithCode(provider.Transient("repository is locked: "+msg, nil), provider.CodeConflict)
	case 12:
		return nil, provider.WithCode(provider.Permanent("wrong repository password", nil), provider.CodeAuth)
	}
	// Older restic and some S3 servers (a missing bucket) exit 1 instead of 10 for a missing
	// repository; restic still prints its "Is there a repository" hint.
	if strings.Contains(msg, "Is there a repository at the following location?") {
		return nil, provider.WithCode(provider.Permanent("repository does not exist: "+msg, nil), provider.CodeNotFound)
	}
	if ctx.Err() != nil {
		return nil, provider.WithCode(provider.Transient("restic timed out", ctx.Err()), provider.CodeTimeout)
	}
	return nil, provider.Business("restic %s failed: %s", args[0], msg)
}

// Health opens the repository (reads its config with the password).
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	r, err := p.open(cn)
	if err != nil {
		return err
	}
	_, err = r.run(ctx, "cat", "config")
	return err
}

// Snapshot is restic's JSON snapshot.
type Snapshot struct {
	ID       string    `json:"id"`
	ShortID  string    `json:"short_id"`
	Time     time.Time `json:"time"`
	Hostname string    `json:"hostname"`
	Paths    []string  `json:"paths"`
	Tags     []string  `json:"tags"`
	Tree     string    `json:"tree"`
	Original string    `json:"original,omitempty"` // set on snapshots made by restic copy
	Summary  *struct {
		TotalFiles int64 `json:"total_files_processed"`
		TotalBytes int64 `json:"total_bytes_processed"`
		DataAdded  int64 `json:"data_added"`
	} `json:"summary"`
}

func (r *runner) snapshots(ctx context.Context) ([]Snapshot, error) {
	out, err := r.run(ctx, "snapshots", "--json")
	if err != nil {
		return nil, err
	}
	var s []Snapshot
	if err := json.Unmarshal(out, &s); err != nil {
		return nil, provider.Transient("cannot parse restic snapshots", err)
	}
	sort.Slice(s, func(i, j int) bool { return s[i].Time.Before(s[j].Time) })
	return s, nil
}

func (r *runner) root() string { return "restic://" + strings.TrimPrefix(r.redact(r.cfg.repo), "/") }

// Discover lists the repository, its size and its snapshots.
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	r, err := p.open(cn)
	if err != nil {
		return nil, err
	}
	snaps, err := r.snapshots(ctx)
	if err != nil {
		return nil, err
	}
	var stats struct {
		TotalSize      int64 `json:"total_size"`
		TotalBlobCount int64 `json:"total_blob_count"`
		Uncompressed   int64 `json:"total_uncompressed_size"`
	}
	if out, err := r.run(ctx, "stats", "--json", "--mode", "raw-data"); err == nil {
		_ = json.Unmarshal(out, &stats)
	}
	root := r.root()
	o := &provider.Observation{ObservedAt: time.Now().UTC()}
	state := map[string]any{"snapshots": len(snaps), "raw_bytes": stats.TotalSize, "blobs": stats.TotalBlobCount}
	if len(snaps) > 0 {
		state["latest_snapshot_at"] = snaps[len(snaps)-1].Time
		state["latest_age_hours"] = int(time.Since(snaps[len(snaps)-1].Time).Hours())
	}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "restic.repository", Name: r.redact(r.cfg.repo), ProviderRef: root,
		Attrs: map[string]any{"backend": strings.SplitN(r.cfg.repo, ":", 2)[0]}, ObservedState: state})
	for _, s := range snaps {
		ref := root + "/snapshot/" + s.ID
		attrs := map[string]any{"time": s.Time, "host": s.Hostname, "paths": s.Paths, "tags": s.Tags}
		if s.Summary != nil {
			attrs["files"], attrs["bytes"], attrs["data_added"] = s.Summary.TotalFiles, s.Summary.TotalBytes, s.Summary.DataAdded
		}
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "restic.snapshot", Name: s.ShortID + " " + s.Hostname + ":" + strings.Join(s.Paths, ","), ProviderRef: ref, Attrs: attrs})
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: root, DstRef: ref, Type: "contains", Method: provider.MethodObservedConfig, Confidence: 1})
	}
	return o, nil
}

// retention reads and validates the keep policy.
func retention(params map[string]any) ([]string, error) {
	var args []string
	total := 0
	for _, k := range []string{"keep_last", "keep_daily", "keep_weekly", "keep_monthly", "keep_yearly"} {
		n := provider.IntParam(params, k, 0)
		if n < 0 || n > 10000 {
			return nil, provider.Business("%s must be between 0 and 10000", k)
		}
		if n > 0 {
			args = append(args, "--"+strings.ReplaceAll(k, "_", "-"), fmt.Sprint(n))
			total += n
		}
	}
	if total == 0 {
		return nil, provider.Business("a retention policy needs at least one keep_* value: forgetting everything is refused")
	}
	if t := provider.StringParam(params, "tag"); t != "" {
		if !tagRe.MatchString(t) {
			return nil, provider.Business("tag is not valid")
		}
		args = append(args, "--tag", t)
	}
	if h := provider.StringParam(params, "host"); h != "" {
		if !tagRe.MatchString(h) {
			return nil, provider.Business("host is not valid")
		}
		args = append(args, "--host", h)
	}
	return args, nil
}

type forgetGroup struct {
	Keep   []Snapshot `json:"keep"`
	Remove []Snapshot `json:"remove"`
}

// wouldRemove runs forget --dry-run and returns kept and removed snapshot ids.
func (r *runner) wouldRemove(ctx context.Context, keep []string) (kept, removed []string, err error) {
	out, err := r.run(ctx, append([]string{"forget", "--dry-run", "--json"}, keep...)...)
	if err != nil {
		return nil, nil, err
	}
	var groups []forgetGroup
	if err := json.Unmarshal(out, &groups); err != nil {
		return nil, nil, provider.Transient("cannot parse restic forget output", err)
	}
	for _, g := range groups {
		if len(g.Keep) == 0 && len(g.Remove) > 0 {
			return nil, nil, provider.Business("the policy would remove every snapshot of a group; refused")
		}
		for _, s := range g.Keep {
			kept = append(kept, s.ID)
		}
		for _, s := range g.Remove {
			removed = append(removed, s.ID)
		}
	}
	sort.Strings(kept)
	sort.Strings(removed)
	return kept, removed, nil
}

func (r *runner) resolve(ctx context.Context, id string) (*Snapshot, error) {
	snaps, err := r.snapshots(ctx)
	if err != nil {
		return nil, err
	}
	if len(snaps) == 0 {
		return nil, provider.WithCode(provider.Business("the repository has no snapshots"), provider.CodeNotFound)
	}
	if id == "" || id == "latest" {
		return &snaps[len(snaps)-1], nil
	}
	if !idRe.MatchString(id) {
		return nil, provider.Business("snapshot must be a snapshot id")
	}
	for i := range snaps {
		if strings.HasPrefix(snaps[i].ID, id) {
			return &snaps[i], nil
		}
	}
	return nil, provider.WithCode(provider.Business("snapshot %s does not exist", id), provider.CodeNotFound)
}

// Plan describes the check, the restore test or the snapshots retention removes.
func (p *Provider) Plan(ctx context.Context, cn provider.Connection, req provider.ChangeRequest) (*provider.Plan, error) {
	r, err := p.open(cn)
	if err != nil {
		return nil, err
	}
	root := r.root()
	switch req.Operation {
	case "restic.check":
		sub := provider.StringParam(req.Params, "read_data_subset")
		if sub != "" && !subRe.MatchString(sub) {
			return nil, provider.Business("read_data_subset must be a percentage (5%%) or a fraction (1/10)")
		}
		return &provider.Plan{Exact: true, TargetRef: root, Facts: map[string]any{"read_data_subset": sub},
			Changes: []provider.PlannedChange{{Action: "check", Type: "restic.repository", ProviderRef: root, Detail: "integrity check (read-only)"}}}, nil
	case "restic.restore_test":
		s, err := r.resolve(ctx, provider.StringParam(req.Params, "snapshot"))
		if err != nil {
			return nil, err
		}
		pl := &provider.Plan{Exact: true, TargetRef: root + "/snapshot/" + s.ID, Facts: map[string]any{"snapshot": s.ID, "time": s.Time},
			Changes: []provider.PlannedChange{{Action: "verify", Type: "restic.snapshot", ProviderRef: root + "/snapshot/" + s.ID, Detail: "restore into a scratch directory and verify"}}}
		if s.Summary != nil && s.Summary.TotalBytes > int64(provider.IntParam(req.Params, "max_bytes", 1<<30)) {
			return nil, provider.Business("snapshot holds %d bytes, above max_bytes", s.Summary.TotalBytes)
		}
		return pl, nil
	case "restic.forget":
		keep, err := retention(req.Params)
		if err != nil {
			return nil, err
		}
		kept, removed, err := r.wouldRemove(ctx, keep)
		if err != nil {
			return nil, err
		}
		pl := &provider.Plan{Exact: true, TargetRef: root, Facts: map[string]any{"keep": kept, "remove": removed, "prune": provider.BoolParam(req.Params, "prune", false)}}
		if len(removed) == 0 {
			pl.Noop = true
			pl.Changes = []provider.PlannedChange{{Action: "noop", Type: "restic.snapshot", ProviderRef: root}}
			return pl, nil
		}
		for _, id := range removed {
			pl.Changes = append(pl.Changes, provider.PlannedChange{Action: "delete", Type: "restic.snapshot", ProviderRef: root + "/snapshot/" + id})
		}
		pl.Warnings = append(pl.Warnings, fmt.Sprintf("%d snapshot(s) will be forgotten; %d kept", len(removed), len(kept)))
		if pl.Facts["prune"] == true {
			pl.Warnings = append(pl.Warnings, "prune removes their data for good")
		}
		return pl, nil
	}
	return nil, provider.Business("unknown operation %q", req.Operation)
}

// Apply runs the operation.
func (p *Provider) Apply(ctx context.Context, cn provider.Connection, req provider.ChangeRequest) (*provider.ApplyResult, error) {
	r, err := p.open(cn)
	if err != nil {
		return nil, err
	}
	switch req.Operation {
	case "restic.check":
		args := []string{"check"}
		if sub := provider.StringParam(req.Params, "read_data_subset"); sub != "" {
			if !subRe.MatchString(sub) {
				return nil, provider.Business("read_data_subset is not valid")
			}
			args = append(args, "--read-data-subset", sub)
		}
		out, err := r.run(ctx, args...)
		if err != nil {
			return nil, err
		}
		return &provider.ApplyResult{Applied: true, Output: lastLines(r.redact(string(out)), 5)}, nil
	case "restic.restore_test":
		s, err := r.resolve(ctx, provider.StringParam(req.Params, "snapshot"))
		if err != nil {
			return nil, err
		}
		files, bytes, err := r.restoreTest(ctx, s, int64(provider.IntParam(req.Params, "max_bytes", 1<<30)))
		if err != nil {
			return nil, err
		}
		return &provider.ApplyResult{Applied: true, Output: []string{fmt.Sprintf("snapshot %s restored and verified: %d files, %d bytes; scratch directory removed", s.ShortID, files, bytes)}}, nil
	case "restic.forget":
		keep, err := retention(req.Params)
		if err != nil {
			return nil, err
		}
		_, removed, err := r.wouldRemove(ctx, keep)
		if err != nil {
			return nil, err
		}
		if len(removed) == 0 {
			return &provider.ApplyResult{Applied: false, Output: []string{"nothing to forget"}}, nil
		}
		// Forget exactly the ids the policy selects now, never a policy re-evaluated by restic.
		args := append([]string{"forget"}, removed...)
		if _, err := r.run(ctx, args...); err != nil {
			return nil, err
		}
		out := []string{fmt.Sprintf("forgot %d snapshot(s)", len(removed))}
		if provider.BoolParam(req.Params, "prune", false) {
			if _, err := r.run(ctx, "prune"); err != nil {
				return &provider.ApplyResult{Applied: true, Output: append(out, "prune failed: "+err.Error())}, nil
			}
			out = append(out, "pruned unreferenced data")
		}
		return &provider.ApplyResult{Applied: true, Output: out}, nil
	}
	return nil, provider.Business("unknown operation %q", req.Operation)
}

func lastLines(s string, n int) []string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return lines
}

// restoreTest restores a snapshot into a scratch directory with --verify and counts what came back.
func (r *runner) restoreTest(ctx context.Context, s *Snapshot, maxBytes int64) (int64, int64, error) {
	dir, err := os.MkdirTemp("", "aetherion-restic-restore-")
	if err != nil {
		return 0, 0, provider.Transient("cannot create scratch directory", err)
	}
	defer os.RemoveAll(dir)
	if _, err := r.run(ctx, "restore", s.ID, "--target", dir, "--verify"); err != nil {
		return 0, 0, err
	}
	var files, size int64
	err = filepath.WalkDir(dir, func(_ string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type().IsRegular() {
			info, err := d.Info()
			if err != nil {
				return err
			}
			files++
			size += info.Size()
			if size > maxBytes {
				return provider.Business("restore exceeded max_bytes")
			}
		}
		return nil
	})
	if err != nil {
		return 0, 0, err
	}
	if s.Summary != nil && s.Summary.TotalFiles > 0 && files != s.Summary.TotalFiles {
		return files, size, provider.Business("restored %d files, snapshot recorded %d", files, s.Summary.TotalFiles)
	}
	if files == 0 {
		return 0, 0, provider.Business("the snapshot restored no files")
	}
	return files, size, nil
}

// Verify checks the outcome independently.
func (p *Provider) Verify(ctx context.Context, cn provider.Connection, req provider.ChangeRequest) (*provider.VerifyResult, error) {
	r, err := p.open(cn)
	if err != nil {
		return nil, err
	}
	var checks []provider.Check
	switch req.Operation {
	case "restic.check":
		_, err := r.run(ctx, "check")
		checks = append(checks, provider.Check{Name: "restic check passes", Passed: err == nil, Detail: errText(err)})
	case "restic.restore_test":
		s, err := r.resolve(ctx, provider.StringParam(req.Params, "snapshot"))
		if err != nil {
			return nil, err
		}
		files, bytes, err := r.restoreTest(ctx, s, int64(provider.IntParam(req.Params, "max_bytes", 1<<30)))
		checks = append(checks, provider.Check{Name: "snapshot restores with matching file count", Passed: err == nil, Detail: fmt.Sprintf("%d files, %d bytes %s", files, bytes, errText(err))})
	case "restic.forget":
		keep, err := retention(req.Params)
		if err != nil {
			return nil, err
		}
		kept, removed, err := r.wouldRemove(ctx, keep)
		if err != nil {
			return nil, err
		}
		checks = append(checks, provider.Check{Name: "the policy selects nothing more to forget", Passed: len(removed) == 0, Detail: strings.Join(removed, ",")},
			provider.Check{Name: "snapshots are kept", Passed: len(kept) > 0, Detail: fmt.Sprintf("%d kept", len(kept))})
		_, err = r.run(ctx, "check")
		checks = append(checks, provider.Check{Name: "repository is consistent", Passed: err == nil, Detail: errText(err)})
	default:
		return nil, provider.Business("unknown operation %q", req.Operation)
	}
	out := provider.Verified
	for _, c := range checks {
		if !c.Passed {
			out = provider.VerifyFailed
		}
	}
	return &provider.VerifyResult{Outcome: out, Checks: checks}, nil
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
