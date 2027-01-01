// Package woodpecker is the first-party Woodpecker CI provider. It discovers the server,
// agents, activated repositories and their recent pipelines, activates a forge repository,
// and runs a manual pipeline with variables, waiting for its result. It talks to the
// Woodpecker REST API with a personal API token; pipeline definitions stay in the repository.
package woodpecker

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/restclient"
)

// Name is the provider identifier.
const Name = "woodpecker"

// Provider implements provider.Provider for Woodpecker CI.
type Provider struct{}

// New returns a provider.
func New() *Provider { return &Provider{} }

var (
	repoRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}/[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
	branchRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$`)
	varRe    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
)

func client(cn provider.Connection) (*restclient.Client, error) {
	c, err := restclient.New(provider.StringParam(cn.Config, "url"), provider.BoolParam(cn.Config, "allow_http", false))
	if err != nil {
		return nil, err
	}
	if cn.Secret == "" {
		return nil, provider.WithCode(provider.Permanent("an API token is required", nil), provider.CodeAuth)
	}
	c.Bearer = cn.Secret
	return c, nil
}

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	repo := provider.ParamSpec{Name: "repo", Type: "string", Required: true, Description: "Repository full name, owner/name"}
	return provider.Capabilities{
		Name: Name, DisplayName: "Woodpecker CI", Category: "ci", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"Woodpecker 3.21 with the Gitea 1.22 forge and the Docker backend"}, Discover: provider.Supported,
		Config:     []provider.ParamSpec{{Name: "url", Type: "string", Required: true}, {Name: "allow_http", Type: "bool", Default: false}},
		SecretHint: "A Woodpecker personal API token (user settings, CLI and API).",
		Operations: []provider.OperationSpec{
			{Name: "woodpecker.activate_repo", Title: "Activate repository", Support: provider.Supported, BaseRisk: "low", Idempotent: true, PlanExact: true,
				Description: "Activates a forge repository in Woodpecker so its pipelines run (Woodpecker adds a webhook on the forge).",
				Rollback:    "deactivate the repository in Woodpecker", Params: []provider.ParamSpec{repo}},
			{Name: "woodpecker.run_pipeline", Title: "Run pipeline", Support: provider.Supported, BaseRisk: "medium", PlanExact: true,
				Description: "Starts a manual pipeline on a branch with variables, waits for it to finish, and fails unless it succeeds. Workflows must allow the manual event.",
				Rollback:    "depends on the pipeline: a run cannot be undone by Woodpecker",
				Params:      []provider.ParamSpec{repo, {Name: "branch", Type: "string"}, {Name: "variables", Type: "object"}, {Name: "wait_minutes", Type: "int", Default: 30}}},
		},
		Limitations: []string{"Pipeline definitions are read-only (they live in the repository).", "Secrets, registries and cron jobs are not managed.",
			"Agents are listed only for admin tokens.", "Pipelines are discovered for the 20 most recent runs of at most 100 repositories."},
		CatalogIDs: []string{"CAP-INT-029"},
	}
}

// ValidateConfig checks configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := restclient.New(provider.StringParam(m, "url"), provider.BoolParam(m, "allow_http", false))
	return err
}

type user struct {
	ID    int64  `json:"id"`
	Login string `json:"login"`
	Admin bool   `json:"admin"`
}

// Health reads the token's user.
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	c, err := client(cn)
	if err != nil {
		return err
	}
	_, err = me(ctx, c)
	return err
}

func me(ctx context.Context, c *restclient.Client) (*user, error) {
	var u user
	code, err := c.Do(ctx, "GET", "/api/user", nil, &u)
	if err != nil {
		return nil, err
	}
	if code == 401 || code == 403 {
		return nil, provider.WithCode(provider.Permanent("token refused", nil), provider.CodeAuth)
	}
	if code != 200 || u.Login == "" {
		return nil, provider.Permanent("not a Woodpecker API", nil)
	}
	return &u, nil
}

type repo struct {
	ID            int64  `json:"id"`
	ForgeRemoteID string `json:"forge_remote_id"`
	FullName      string `json:"full_name"`
	DefaultBranch string `json:"default_branch"`
	ForgeURL      string `json:"forge_url"`
	Active        bool   `json:"active"`
	Visibility    string `json:"visibility"`
	Trusted       any    `json:"trusted"`
}

type pipeline struct {
	ID       int64  `json:"id"`
	Number   int    `json:"number"`
	Event    string `json:"event"`
	Status   string `json:"status"`
	Branch   string `json:"branch"`
	Commit   string `json:"commit"`
	Started  int64  `json:"started"`
	Finished int64  `json:"finished"`
}

func lookup(ctx context.Context, c *restclient.Client, full string) (*repo, error) {
	if !repoRe.MatchString(full) {
		return nil, provider.Business("repo must be owner/name")
	}
	var r repo
	code, err := c.Do(ctx, "GET", "/api/repos/lookup/"+full, nil, &r)
	if err != nil {
		return nil, err
	}
	if code == 404 || !r.Active {
		return nil, nil
	}
	if code != 200 {
		return nil, provider.Transient(fmt.Sprintf("repository lookup returned %d", code), nil)
	}
	return &r, nil
}

func forgeRepo(ctx context.Context, c *restclient.Client, full string) (*repo, error) {
	var rs []repo
	if _, err := c.Do(ctx, "GET", "/api/user/repos?all=true", nil, &rs); err != nil {
		return nil, err
	}
	for i := range rs {
		if strings.EqualFold(rs[i].FullName, full) {
			return &rs[i], nil
		}
	}
	return nil, provider.WithCode(provider.Business("the forge has no repository %s visible to this token", full), provider.CodeNotFound)
}

// Discover reads the server, agents, repositories and recent pipelines.
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	c, err := client(cn)
	if err != nil {
		return nil, err
	}
	u, err := me(ctx, c)
	if err != nil {
		return nil, err
	}
	srv := "woodpecker://" + strings.TrimPrefix(strings.TrimPrefix(c.Base, "https://"), "http://")
	var ver struct {
		Version string `json:"version"`
	}
	_, _ = c.Do(ctx, "GET", "/version", nil, &ver)
	o := &provider.Observation{ObservedAt: time.Now().UTC(), Coverage: map[string]any{"source": "Woodpecker REST API", "not_inspected": []string{"logs", "secrets"}}}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "woodpecker.server", Name: c.Base, ProviderRef: srv,
		Attrs: map[string]any{"version": ver.Version, "user": u.Login, "admin": u.Admin}, ObservedState: map[string]any{"reachable": true}})
	rel := func(a, b string) {
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: a, DstRef: b, Type: "contains", Method: provider.MethodObservedConfig, Confidence: 1})
	}
	if u.Admin {
		var agents []struct {
			ID          int64  `json:"id"`
			Name        string `json:"name"`
			Platform    string `json:"platform"`
			Backend     string `json:"backend"`
			Capacity    int    `json:"capacity"`
			Version     string `json:"version"`
			LastContact int64  `json:"last_contact"`
		}
		if code, err := c.Do(ctx, "GET", "/api/agents", nil, &agents); err == nil && code == 200 {
			for _, a := range agents {
				ref := srv + "/agent/" + strconv.FormatInt(a.ID, 10)
				st := map[string]any{"capacity": a.Capacity}
				if a.LastContact > 0 {
					st["last_contact"] = time.Unix(a.LastContact, 0).UTC()
				}
				o.Entities = append(o.Entities, provider.EntityObservation{Type: "woodpecker.agent", Name: a.Name, ProviderRef: ref,
					Attrs: map[string]any{"platform": a.Platform, "backend": a.Backend, "version": a.Version}, ObservedState: st})
				rel(srv, ref)
			}
		}
	} else {
		o.NotRead("agents are listed only for admin tokens", provider.Scope{Type: "woodpecker.agent"})
	}
	var repos []repo
	if _, err := c.Do(ctx, "GET", "/api/user/repos", nil, &repos); err != nil {
		return nil, err
	}
	for i, r := range repos {
		if i >= 100 {
			o.NotRead("pipelines discovered for the first 100 repositories only", provider.Scope{Type: "woodpecker.repo"}, provider.Scope{Type: "woodpecker.pipeline"})
			break
		}
		if !r.Active {
			continue
		}
		ref := srv + "/repo/" + r.FullName
		var ps []pipeline
		_, _ = c.Do(ctx, "GET", fmt.Sprintf("/api/repos/%d/pipelines?per_page=20", r.ID), nil, &ps)
		st := map[string]any{"active": true}
		if len(ps) > 0 {
			st["last_pipeline"] = ps[0].Number
			st["last_status"] = ps[0].Status
		}
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "woodpecker.repo", Name: r.FullName, ProviderRef: ref,
			Attrs: map[string]any{"default_branch": r.DefaultBranch, "forge_url": r.ForgeURL, "visibility": r.Visibility}, ObservedState: st})
		rel(srv, ref)
		for _, pl := range ps {
			pref := fmt.Sprintf("%s/pipeline/%d", ref, pl.Number)
			o.Entities = append(o.Entities, provider.EntityObservation{Type: "woodpecker.pipeline", Name: fmt.Sprintf("%s#%d", r.FullName, pl.Number), ProviderRef: pref,
				Attrs: map[string]any{"event": pl.Event, "branch": pl.Branch, "commit": pl.Commit}, ObservedState: map[string]any{"status": pl.Status}})
			rel(ref, pref)
		}
	}
	return o, nil
}

func variables(raw map[string]any) (map[string]string, error) {
	out := map[string]string{}
	if len(raw) > 50 {
		return nil, provider.Business("at most 50 variables")
	}
	for k, v := range raw {
		if !varRe.MatchString(k) {
			return nil, provider.Business("variable %q must be an identifier", k)
		}
		s := fmt.Sprint(v)
		if len(s) > 4096 {
			return nil, provider.Business("variable %s is longer than 4096 characters", k)
		}
		out[k] = s
	}
	return out, nil
}

// Plan reads the repository and states what will happen.
func (p *Provider) Plan(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	c, err := client(cn)
	if err != nil {
		return nil, err
	}
	full := provider.StringParam(r.Params, "repo")
	active, err := lookup(ctx, c, full)
	if err != nil {
		return nil, err
	}
	ref := "woodpecker://" + strings.TrimPrefix(strings.TrimPrefix(c.Base, "https://"), "http://") + "/repo/" + full
	pl := &provider.Plan{Exact: true, TargetRef: ref, Facts: map[string]any{"active": active != nil}}
	switch r.Operation {
	case "woodpecker.activate_repo":
		if active != nil {
			pl.Noop = true
			pl.Changes = []provider.PlannedChange{{Action: "noop", Type: "woodpecker.repo", ProviderRef: ref, Detail: "already active"}}
			return pl, nil
		}
		fr, err := forgeRepo(ctx, c, full)
		if err != nil {
			return nil, err
		}
		pl.Facts["forge_remote_id"] = fr.ForgeRemoteID
		pl.Changes = []provider.PlannedChange{{Action: "create", Type: "woodpecker.repo", ProviderRef: ref, Detail: "activate; Woodpecker adds a webhook on the forge"}}
		pl.Statements = []string{"POST /api/repos?forge_remote_id=" + fr.ForgeRemoteID}
	case "woodpecker.run_pipeline":
		if active == nil {
			return nil, provider.WithCode(provider.Business("repository %s is not active in Woodpecker", full), provider.CodeNotFound)
		}
		branch := provider.StringParam(r.Params, "branch")
		if branch == "" {
			branch = active.DefaultBranch
		}
		if !branchRe.MatchString(branch) || strings.Contains(branch, "..") {
			return nil, provider.Business("branch is not a valid branch name")
		}
		raw, _ := r.Params["variables"].(map[string]any)
		vars, err := variables(raw)
		if err != nil {
			return nil, err
		}
		pl.Facts["branch"], pl.Facts["variables"] = branch, len(vars)
		pl.Changes = []provider.PlannedChange{{Action: "run", Type: "woodpecker.pipeline", ProviderRef: ref, Detail: "manual pipeline on " + branch}}
		pl.Statements = []string{fmt.Sprintf("POST /api/repos/%d/pipelines branch=%s", active.ID, branch)}
		pl.Warnings = append(pl.Warnings, "the pipeline runs whatever the repository's workflows define for the manual event")
	default:
		return nil, provider.Business("unknown operation %q", r.Operation)
	}
	return pl, nil
}

// Apply activates the repository or runs the pipeline and waits for it.
func (p *Provider) Apply(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	pl, err := p.Plan(ctx, cn, r)
	if err != nil {
		return nil, err
	}
	if pl.Noop {
		return &provider.ApplyResult{Applied: false, Output: []string{"already active"}}, nil
	}
	c, _ := client(cn)
	full := provider.StringParam(r.Params, "repo")
	switch r.Operation {
	case "woodpecker.activate_repo":
		var out repo
		code, err := c.Do(ctx, "POST", "/api/repos?forge_remote_id="+url.QueryEscape(fmt.Sprint(pl.Facts["forge_remote_id"])), []byte{}, &out)
		if err != nil {
			return nil, err
		}
		if code >= 300 {
			return nil, provider.Business("activation returned %d", code)
		}
		return &provider.ApplyResult{Applied: true, Output: []string{fmt.Sprintf("%s active as repository %d", out.FullName, out.ID)}}, nil
	case "woodpecker.run_pipeline":
	default:
		return nil, provider.Business("unknown operation %q", r.Operation)
	}
	active, err := lookup(ctx, c, full)
	if err != nil || active == nil {
		return nil, provider.Business("repository %s is no longer active", full)
	}
	raw, _ := r.Params["variables"].(map[string]any)
	vars, _ := variables(raw)
	var started pipeline
	code, err := c.Do(ctx, "POST", fmt.Sprintf("/api/repos/%d/pipelines", active.ID), map[string]any{"branch": pl.Facts["branch"], "variables": vars}, &started)
	if err != nil {
		return nil, err
	}
	if code >= 300 || started.Number == 0 {
		return nil, provider.Business("Woodpecker did not start a pipeline (%d); the workflows may not allow the manual event", code)
	}
	wait := time.Duration(provider.IntParam(r.Params, "wait_minutes", 30)) * time.Minute
	if wait <= 0 || wait > 6*time.Hour {
		wait = 30 * time.Minute
	}
	deadline := time.Now().Add(wait)
	for {
		var cur pipeline
		if _, err := c.Do(ctx, "GET", fmt.Sprintf("/api/repos/%d/pipelines/%d", active.ID, started.Number), nil, &cur); err != nil {
			return nil, err
		}
		switch cur.Status {
		case "success":
			return &provider.ApplyResult{Applied: true, Output: []string{fmt.Sprintf("%s #%d succeeded", full, cur.Number)}}, nil
		case "failure", "error", "killed", "declined", "blocked":
			return nil, provider.Business("%s #%d finished %s", full, cur.Number, cur.Status)
		}
		if time.Now().After(deadline) {
			return nil, provider.WithCode(provider.Transient(fmt.Sprintf("%s #%d still %s after %s", full, cur.Number, cur.Status, wait), nil), provider.CodeTimeout)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

// Verify reads the repository back.
func (p *Provider) Verify(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	c, err := client(cn)
	if err != nil {
		return nil, err
	}
	full := provider.StringParam(r.Params, "repo")
	active, err := lookup(ctx, c, full)
	if err != nil {
		return nil, err
	}
	var check provider.Check
	switch r.Operation {
	case "woodpecker.activate_repo":
		check = provider.Check{Name: "the repository is active", Passed: active != nil}
	case "woodpecker.run_pipeline":
		check = provider.Check{Name: "the repository's latest manual pipeline succeeded"}
		if active != nil {
			var ps []pipeline
			if _, err := c.Do(ctx, "GET", fmt.Sprintf("/api/repos/%d/pipelines?per_page=20", active.ID), nil, &ps); err != nil {
				return nil, err
			}
			for _, x := range ps {
				if x.Event == "manual" {
					check.Passed, check.Detail = x.Status == "success", fmt.Sprintf("#%d %s", x.Number, x.Status)
					break
				}
			}
		}
	default:
		return nil, provider.Business("unknown operation %q", r.Operation)
	}
	out := provider.Verified
	if !check.Passed {
		out = provider.VerifyFailed
	}
	return &provider.VerifyResult{Outcome: out, Checks: []provider.Check{check}}, nil
}
