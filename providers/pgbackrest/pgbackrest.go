// Package pgbackrest is the first-party pgBackRest provider. Over SSH (pinned host key) it runs
// pgbackrest on the database host: it discovers stanzas, repositories and backups with their
// type, size and WAL range, takes full, differential and incremental backups, and runs the
// archive check. Verification reads the backup set back and runs pgbackrest verify.
package pgbackrest

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/sshexec"
)

// Name is the provider identifier.
const Name = "pgbackrest"

// Provider implements provider.Provider for pgBackRest.
type Provider struct{}

// New returns a provider.
func New() *Provider { return &Provider{} }

var (
	stanzaRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	userRe   = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	binRe    = regexp.MustCompile(`^/[A-Za-z0-9._/-]{1,200}$`)
)

type config struct {
	target sshexec.Target
	runAs  string
	bin    string
}

func parseConfig(m map[string]any) (config, error) {
	t, err := sshexec.ParseTarget(m, 22)
	if err != nil {
		return config{}, provider.Business("%v", err)
	}
	c := config{target: t, runAs: provider.StringParam(m, "run_as"), bin: provider.StringParam(m, "pgbackrest_path")}
	if c.bin == "" {
		c.bin = "/usr/bin/pgbackrest"
	}
	if !binRe.MatchString(c.bin) || strings.Contains(c.bin, "..") {
		return c, provider.Business("pgbackrest_path must be an absolute path")
	}
	if c.runAs != "" && !userRe.MatchString(c.runAs) {
		return c, provider.Business("run_as is not a user name")
	}
	return c, nil
}

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	st := provider.ParamSpec{Name: "stanza", Type: "string", Required: true}
	return provider.Capabilities{
		Name: Name, DisplayName: "pgBackRest", Category: "backup", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"pgBackRest 2.50 with PostgreSQL 16 (Ubuntu 24.04)"}, Discover: provider.Supported,
		Config: []provider.ParamSpec{{Name: "host", Type: "string", Required: true}, {Name: "port", Type: "int", Default: 22}, {Name: "user", Type: "string", Required: true},
			{Name: "host_key", Type: "string", Required: true, Description: "The host's public key; unknown keys are never trusted"},
			{Name: "run_as", Type: "string", Description: "Run pgbackrest through sudo -n as this user (usually postgres)"},
			{Name: "pgbackrest_path", Type: "string", Default: "/usr/bin/pgbackrest"}},
		SecretHint: "The SSH private key.",
		Operations: []provider.OperationSpec{
			{Name: "pgbackrest.backup", Title: "Take a backup", Support: provider.Supported, BaseRisk: "medium", PlanExact: false,
				Description: "Takes a full, differential (changes since the last full) or incremental (changes since the last backup) backup. Differential and incremental backups need an existing full backup. Verification checks the newest backup is of the requested type, finished recently without error, and that pgbackrest verify passes.",
				Rollback:    "none needed: a backup adds a backup set; the repository's retention settings may expire older sets after a full backup",
				Params: []provider.ParamSpec{st, {Name: "type", Type: "string", Required: true, Description: "full, diff or incr"},
					{Name: "max_age_minutes", Type: "int", Default: 60, Description: "How recent the backup must be for verification"}}},
			{Name: "pgbackrest.check", Title: "Check archiving", Support: provider.Supported, BaseRisk: "low", Idempotent: true, PlanExact: true,
				Description: "Runs pgbackrest check: the configuration is valid and a WAL segment reaches the repository (this forces one WAL switch).",
				Rollback:    "none needed", Params: []provider.ParamSpec{st}},
		},
		Limitations: []string{"Restores are not run by AETHERION; restore rehearsals remain a manual or Ansible step.",
			"Repository retention is pgBackRest's own setting; the plan warns that a full backup may expire older sets but cannot list which.",
			"Backup size and duration are not predicted.", "One stanza per operation; repositories other than repo1 are reported but not selected."},
		CatalogIDs: []string{"CAP-INT-099", "CAP-BDR-002"},
	}
}

// ValidateConfig checks configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := parseConfig(m)
	return err
}

type host struct {
	c config
	s *sshexec.Session
}

func open(ctx context.Context, cn provider.Connection) (*host, error) {
	c, err := parseConfig(cn.Config)
	if err != nil {
		return nil, err
	}
	s, err := sshexec.Dial(ctx, c.target, cn.Secret)
	if err != nil {
		return nil, err
	}
	return &host{c: c, s: s}, nil
}

func (h *host) close() { h.s.Close() }

// run executes pgbackrest with fixed, validated arguments.
func (h *host) run(ctx context.Context, timeout time.Duration, args ...string) (string, error) {
	parts := []string{}
	if h.c.runAs != "" {
		parts = append(parts, "sudo", "-n", "-u", h.c.runAs)
	}
	parts = append(parts, h.c.bin)
	for _, a := range args {
		parts = append(parts, sshexec.Quote(a))
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, errOut, code, err := h.s.Run(ctx, strings.Join(parts, " "))
	if err != nil {
		return "", err
	}
	if code != 0 {
		msg := strings.TrimSpace(errOut + "\n" + out)
		if len(msg) > 600 {
			msg = msg[len(msg)-600:]
		}
		return out, provider.Business("pgbackrest %s exited %d: %s", args[len(args)-1], code, msg)
	}
	return out, nil
}

type backup struct {
	Label     string  `json:"label"`
	Type      string  `json:"type"`
	Error     bool    `json:"error"`
	Prior     *string `json:"prior"`
	Timestamp struct {
		Start int64 `json:"start"`
		Stop  int64 `json:"stop"`
	} `json:"timestamp"`
	Info struct {
		Size       int64 `json:"size"`
		Delta      int64 `json:"delta"`
		Repository struct {
			Size  int64 `json:"size"`
			Delta int64 `json:"delta"`
		} `json:"repository"`
	} `json:"info"`
	Archive struct {
		Start string `json:"start"`
		Stop  string `json:"stop"`
	} `json:"archive"`
}

type stanza struct {
	Name   string `json:"name"`
	Status struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"status"`
	Cipher string `json:"cipher"`
	DB     []struct {
		Version  string `json:"version"`
		SystemID int64  `json:"system-id"`
	} `json:"db"`
	Archive []struct {
		ID  string  `json:"id"`
		Min *string `json:"min"`
		Max *string `json:"max"`
	} `json:"archive"`
	Backup []backup `json:"backup"`
}

func (h *host) info(ctx context.Context, name string) ([]stanza, error) {
	args := []string{"--output=json"}
	if name != "" {
		args = append(args, "--stanza="+name)
	}
	out, err := h.run(ctx, 2*time.Minute, append(args, "info")...)
	if err != nil {
		return nil, err
	}
	var st []stanza
	if err := json.Unmarshal([]byte(out), &st); err != nil {
		return nil, provider.Permanent("pgbackrest info did not return JSON", err)
	}
	return st, nil
}

// Health runs pgbackrest info.
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	h, err := open(ctx, cn)
	if err != nil {
		return err
	}
	defer h.close()
	_, err = h.info(ctx, "")
	return err
}

// Discover lists stanzas and their backup sets.
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	h, err := open(ctx, cn)
	if err != nil {
		return nil, err
	}
	defer h.close()
	sts, err := h.info(ctx, "")
	if err != nil {
		return nil, err
	}
	root := "pgbackrest://" + h.c.target.Addr
	o := &provider.Observation{ObservedAt: time.Now().UTC()}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "pgbackrest.host", Name: h.c.target.Addr, ProviderRef: root})
	rel := func(src, dst, typ string) {
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: src, DstRef: dst, Type: typ, Method: provider.MethodObservedConfig, Confidence: 1})
	}
	for _, st := range sts {
		sref := root + "/" + st.Name
		attrs := map[string]any{"cipher": st.Cipher}
		if len(st.DB) > 0 {
			attrs["pg_version"], attrs["system_id"] = st.DB[len(st.DB)-1].Version, st.DB[len(st.DB)-1].SystemID
		}
		state := map[string]any{"status": st.Status.Message, "status_code": st.Status.Code, "backups": len(st.Backup)}
		if len(st.Archive) > 0 && st.Archive[0].Max != nil {
			state["wal_min"], state["wal_max"] = deref(st.Archive[0].Min), deref(st.Archive[0].Max)
		}
		if n := len(st.Backup); n > 0 {
			state["last_backup"] = st.Backup[n-1].Label
			state["last_backup_at"] = time.Unix(st.Backup[n-1].Timestamp.Stop, 0).UTC()
		}
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "pgbackrest.stanza", Name: st.Name, ProviderRef: sref, Attrs: attrs, ObservedState: state})
		rel(root, sref, "contains")
		for _, b := range st.Backup {
			bref := sref + "/" + b.Label
			o.Entities = append(o.Entities, provider.EntityObservation{Type: "pgbackrest.backup", Name: b.Label, ProviderRef: bref,
				Attrs: map[string]any{"type": b.Type, "started": time.Unix(b.Timestamp.Start, 0).UTC(), "finished": time.Unix(b.Timestamp.Stop, 0).UTC(),
					"size": b.Info.Size, "delta": b.Info.Delta, "repo_size": b.Info.Repository.Size, "repo_delta": b.Info.Repository.Delta,
					"wal_start": b.Archive.Start, "wal_stop": b.Archive.Stop},
				ObservedState: map[string]any{"error": b.Error}})
			rel(sref, bref, "contains")
			if b.Prior != nil {
				rel(bref, sref+"/"+*b.Prior, "depends_on")
			}
		}
	}
	return o, nil
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func params(r provider.ChangeRequest) (string, string, error) {
	st := provider.StringParam(r.Params, "stanza")
	if !stanzaRe.MatchString(st) {
		return "", "", provider.Business("stanza must be a simple name")
	}
	typ := provider.StringParam(r.Params, "type")
	if r.Operation == "pgbackrest.backup" && typ != "full" && typ != "diff" && typ != "incr" {
		return "", "", provider.Business("type must be full, diff or incr")
	}
	return st, typ, nil
}

func (h *host) stanza(ctx context.Context, name string) (*stanza, error) {
	sts, err := h.info(ctx, name)
	if err != nil {
		return nil, err
	}
	for i := range sts {
		if sts[i].Name == name && sts[i].Status.Code != 1 { // 1 = missing stanza path
			return &sts[i], nil
		}
	}
	return nil, provider.WithCode(provider.Business("stanza %q does not exist on this host", name), provider.CodeNotFound)
}

// Plan states what the backup is based on.
func (p *Provider) Plan(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	name, typ, err := params(r)
	if err != nil {
		return nil, err
	}
	h, err := open(ctx, cn)
	if err != nil {
		return nil, err
	}
	defer h.close()
	st, err := h.stanza(ctx, name)
	if err != nil {
		return nil, err
	}
	ref := "pgbackrest:" + h.c.target.Addr + "/" + name
	switch r.Operation {
	case "pgbackrest.check":
		return &provider.Plan{Exact: true, TargetRef: ref, Changes: []provider.PlannedChange{{Action: "update", Type: "pgbackrest.stanza", ProviderRef: ref,
			Detail: "run pgbackrest check (forces one WAL switch)"}}}, nil
	case "pgbackrest.backup":
		var lastFull, last *backup
		for i := range st.Backup {
			b := &st.Backup[i]
			if b.Error {
				continue
			}
			last = b
			if b.Type == "full" {
				lastFull = b
			}
		}
		pl := &provider.Plan{Exact: false, TargetRef: ref, Facts: map[string]any{"type": typ, "backups_before": len(st.Backup)}}
		detail := typ + " backup"
		switch typ {
		case "diff":
			if lastFull == nil {
				return nil, provider.WithCode(provider.Business("no full backup exists yet: take a full backup first"), provider.CodeConflict)
			}
			detail += " of changes since full backup " + lastFull.Label
			pl.Facts["based_on"] = lastFull.Label
		case "incr":
			if last == nil {
				return nil, provider.WithCode(provider.Business("no backup exists yet: take a full backup first"), provider.CodeConflict)
			}
			detail += " of changes since " + last.Label
			pl.Facts["based_on"] = last.Label
		case "full":
			if lastFull != nil {
				pl.Facts["last_full_size"] = lastFull.Info.Size
			}
			pl.Warnings = append(pl.Warnings, "after a full backup pgBackRest applies the repository's retention settings and may expire older backup sets and their WAL")
		}
		if st.Status.Code != 0 && st.Status.Code != 2 { // 2 = no valid backups yet
			pl.Warnings = append(pl.Warnings, "stanza status: "+st.Status.Message)
		}
		pl.Changes = []provider.PlannedChange{{Action: "create", Type: "pgbackrest.backup", ProviderRef: ref, Detail: detail}}
		return pl, nil
	}
	return nil, provider.Business("unknown operation %q", r.Operation)
}

// Apply runs the backup or check.
func (p *Provider) Apply(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	pl, err := p.Plan(ctx, cn, r)
	if err != nil {
		return nil, err
	}
	name, typ, _ := params(r)
	h, err := open(ctx, cn)
	if err != nil {
		return nil, err
	}
	defer h.close()
	if r.Operation == "pgbackrest.check" {
		if _, err := h.run(ctx, 10*time.Minute, "--stanza="+name, "check"); err != nil {
			return nil, err
		}
		return &provider.ApplyResult{Applied: true, Output: []string{"archive check passed for stanza " + name}}, nil
	}
	if _, err := h.run(ctx, 12*time.Hour, "--stanza="+name, "--type="+typ, "backup"); err != nil {
		return nil, err
	}
	st, err := h.stanza(ctx, name)
	if err != nil {
		return nil, err
	}
	out := []string{pl.Changes[0].Detail}
	if n := len(st.Backup); n > 0 {
		b := st.Backup[n-1]
		out = append(out, fmt.Sprintf("backup %s: %d bytes of data, %d bytes stored in the repository, WAL %s to %s", b.Label, b.Info.Size, b.Info.Repository.Delta, b.Archive.Start, b.Archive.Stop))
	}
	return &provider.ApplyResult{Applied: true, Output: out}, nil
}

// Verify checks the backup set and runs pgbackrest verify.
func (p *Provider) Verify(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	name, typ, err := params(r)
	if err != nil {
		return nil, err
	}
	h, err := open(ctx, cn)
	if err != nil {
		return nil, err
	}
	defer h.close()
	var checks []provider.Check
	if r.Operation == "pgbackrest.check" {
		_, err := h.run(ctx, 10*time.Minute, "--stanza="+name, "check")
		checks = append(checks, provider.Check{Name: "pgbackrest check passes", Passed: err == nil, Detail: errText(err)})
	} else {
		st, err := h.stanza(ctx, name)
		if err != nil {
			return nil, err
		}
		maxAge := time.Duration(provider.IntParam(r.Params, "max_age_minutes", 60)) * time.Minute
		if n := len(st.Backup); n == 0 {
			checks = append(checks, provider.Check{Name: "a backup exists", Passed: false})
		} else {
			b := st.Backup[n-1]
			age := time.Since(time.Unix(b.Timestamp.Stop, 0))
			checks = append(checks,
				provider.Check{Name: "newest backup has the requested type", Passed: b.Type == typ, Detail: b.Label + " (" + b.Type + ")"},
				provider.Check{Name: "newest backup finished without error", Passed: !b.Error},
				provider.Check{Name: "newest backup is recent", Passed: age >= -5*time.Minute && age <= maxAge, Detail: fmt.Sprintf("finished %s ago", age.Round(time.Second))},
				provider.Check{Name: "WAL needed for consistency is archived", Passed: b.Archive.Start != "" && b.Archive.Stop != ""})
		}
		_, verr := h.run(ctx, 2*time.Hour, "--stanza="+name, "verify")
		checks = append(checks, provider.Check{Name: "pgbackrest verify passes (checksums of backup files and WAL)", Passed: verr == nil, Detail: errText(verr)})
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
