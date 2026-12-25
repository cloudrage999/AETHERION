package harbor

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"strconv"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/restclient"
)

type policy struct {
	name                         string
	public, autoScan, preventVul *bool
	severity                     *string
	limitGB                      *int64
}

func boolp(m map[string]any, k string) *bool {
	if _, ok := m[k]; !ok {
		return nil
	}
	v := provider.BoolParam(m, k, false)
	return &v
}

func parse(r provider.ChangeRequest) (policy, error) {
	p := policy{name: provider.StringParam(r.Params, "name"), public: boolp(r.Params, "public"), autoScan: boolp(r.Params, "auto_scan"), preventVul: boolp(r.Params, "prevent_vulnerable")}
	if !projectRe.MatchString(p.name) || len(p.name) > 255 {
		return p, provider.Business("name must be lowercase letters, digits and . _ - (Harbor project rules)")
	}
	if v, ok := r.Params["severity"]; ok {
		s := fmt.Sprint(v)
		if !slices.Contains(severities, s) {
			return p, provider.Business("severity must be none, low, medium, high or critical")
		}
		p.severity = &s
	}
	if _, ok := r.Params["storage_limit_gb"]; ok {
		g := int64(provider.IntParam(r.Params, "storage_limit_gb", -2))
		if g < -1 || g == 0 || g > 1<<20 {
			return p, provider.Business("storage_limit_gb must be -1 (unlimited) or 1 to 1048576")
		}
		p.limitGB = &g
	}
	switch r.Operation {
	case "harbor.create_project", "harbor.set_project_policy":
	case "harbor.delete_project":
		if p.public != nil || p.autoScan != nil || p.preventVul != nil || p.severity != nil || p.limitGB != nil {
			return p, provider.Business("delete_project takes only name")
		}
	default:
		return p, provider.Business("unknown operation %q", r.Operation)
	}
	if r.Operation == "harbor.set_project_policy" && p.public == nil && p.autoScan == nil && p.preventVul == nil && p.severity == nil && p.limitGB == nil {
		return p, provider.Business("set at least one of public, auto_scan, prevent_vulnerable, severity, storage_limit_gb")
	}
	return p, nil
}

func bytesOf(g int64) int64 {
	if g < 0 {
		return -1
	}
	return g << 30
}

// current is the project as guards and verification read it.
type current struct {
	pr *project
	q  *quota
}

func read(ctx context.Context, c *restclient.Client, name string) (current, error) {
	pr, err := getProject(ctx, c, name)
	if err != nil || pr == nil {
		return current{}, err
	}
	q, err := projectQuota(ctx, c, pr.ID)
	return current{pr: pr, q: q}, err
}

func (cu current) values() map[string]any {
	m := cu.pr.Metadata
	out := map[string]any{"public": m["public"] == "true", "auto_scan": m["auto_scan"] == "true", "prevent_vulnerable": m["prevent_vul"] == "true", "severity": m["severity"]}
	if cu.q != nil {
		out["storage_limit_gb"] = gb(cu.q.Hard.Storage)
	}
	return out
}

// diff lists what the policy would change.
func (p policy) diff(cu current) []string {
	var out []string
	m := cu.pr.Metadata
	chk := func(k string, want *bool, have string) {
		if want != nil && (have == "true") != *want {
			out = append(out, fmt.Sprintf("%s %v -> %v", k, have == "true", *want))
		}
	}
	chk("public", p.public, m["public"])
	chk("auto_scan", p.autoScan, m["auto_scan"])
	chk("prevent_vulnerable", p.preventVul, m["prevent_vul"])
	if p.severity != nil && m["severity"] != *p.severity {
		out = append(out, "severity "+m["severity"]+" -> "+*p.severity)
	}
	if p.limitGB != nil && cu.q != nil && cu.q.Hard.Storage != bytesOf(*p.limitGB) {
		out = append(out, fmt.Sprintf("storage_limit_gb %v -> %d", gb(cu.q.Hard.Storage), *p.limitGB))
	}
	return out
}

func (p policy) metadata() map[string]string {
	m := map[string]string{}
	set := func(k string, v *bool) {
		if v != nil {
			m[k] = strconv.FormatBool(*v)
		}
	}
	set("public", p.public)
	set("auto_scan", p.autoScan)
	set("prevent_vul", p.preventVul)
	if p.severity != nil {
		m["severity"] = *p.severity
	}
	return m
}

// Plan reads the project and states the exact steps.
func (pv *Provider) Plan(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	p, err := parse(r)
	if err != nil {
		return nil, err
	}
	c, err := client(cn)
	if err != nil {
		return nil, err
	}
	cu, err := read(ctx, c, p.name)
	if err != nil {
		return nil, err
	}
	u, _ := url.Parse(c.Base)
	ref := "harbor://" + u.Host + "/project/" + p.name
	pl := &provider.Plan{Exact: true, TargetRef: ref, Facts: map[string]any{"exists": cu.pr != nil}}
	if cu.pr != nil {
		pl.Facts["previous"] = cu.values()
		pl.Facts["repo_count"] = cu.pr.RepoCount
	}
	noop := func(d string) (*provider.Plan, error) {
		pl.Noop = true
		pl.Changes = []provider.PlannedChange{{Action: "noop", Type: "harbor.project", ProviderRef: ref, Detail: d}}
		return pl, nil
	}
	switch r.Operation {
	case "harbor.create_project":
		if cu.pr != nil {
			if d := p.diff(cu); len(d) == 0 {
				return noop("exists with these settings")
			}
			return nil, provider.WithCode(provider.Business("project %s exists with other settings; use harbor.set_project_policy", p.name), provider.CodeConflict)
		}
		pl.Changes = []provider.PlannedChange{{Action: "create", Type: "harbor.project", ProviderRef: ref}}
		pl.Statements = []string{"POST /api/v2.0/projects " + p.name}
	case "harbor.set_project_policy":
		if cu.pr == nil {
			return nil, provider.WithCode(provider.Business("project %s not found", p.name), provider.CodeNotFound)
		}
		d := p.diff(cu)
		if len(d) == 0 {
			return noop("already set")
		}
		pl.Changes = []provider.PlannedChange{{Action: "update", Type: "harbor.project", ProviderRef: ref, Detail: fmt.Sprint(d)}}
		pl.Statements = []string{"PUT /api/v2.0/projects/" + p.name}
		if p.limitGB != nil {
			pl.Statements = append(pl.Statements, "PUT /api/v2.0/quotas/"+strconv.Itoa(cu.q.ID))
		}
		if p.public != nil && *p.public && cu.pr.Metadata["public"] != "true" {
			pl.Warnings = append(pl.Warnings, "makes every image in the project pullable without credentials")
		}
	case "harbor.delete_project":
		if cu.pr == nil {
			return noop("already absent")
		}
		if cu.pr.RepoCount > 0 {
			return nil, provider.Business("project %s holds %d repositories; only empty projects are deleted", p.name, cu.pr.RepoCount)
		}
		pl.Changes = []provider.PlannedChange{{Action: "delete", Type: "harbor.project", ProviderRef: ref, Detail: "empty"}}
		pl.Statements = []string{"DELETE /api/v2.0/projects/" + p.name}
	}
	return pl, nil
}

// Apply re-reads the project and acts.
func (pv *Provider) Apply(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	p, err := parse(r)
	if err != nil {
		return nil, err
	}
	c, err := client(cn)
	if err != nil {
		return nil, err
	}
	cu, err := read(ctx, c, p.name)
	if err != nil {
		return nil, err
	}
	path := api + "/projects/" + url.PathEscape(p.name)
	switch r.Operation {
	case "harbor.create_project":
		if cu.pr != nil {
			if len(p.diff(cu)) == 0 {
				return &provider.ApplyResult{Applied: false, Output: []string{"project already exists"}}, nil
			}
			return nil, provider.WithCode(provider.Business("project now exists with other settings"), provider.CodeConflict)
		}
		body := map[string]any{"project_name": p.name, "metadata": p.metadata()}
		if p.limitGB != nil {
			body["storage_limit"] = bytesOf(*p.limitGB)
		}
		if code, err := c.Do(ctx, "POST", api+"/projects", body, nil); err != nil || code != 201 {
			if err == nil {
				err = provider.Business("Harbor answered %d", code)
			}
			return nil, err
		}
		return &provider.ApplyResult{Applied: true, Output: []string{"created project " + p.name}}, nil
	case "harbor.set_project_policy":
		if cu.pr == nil {
			return nil, provider.WithCode(provider.Business("project %s not found", p.name), provider.CodeNotFound)
		}
		var out []string
		if md := p.metadata(); len(md) > 0 {
			if code, err := c.Do(ctx, "PUT", path, map[string]any{"metadata": md}, nil); err != nil || code != 200 {
				if err == nil {
					err = provider.Business("Harbor answered %d", code)
				}
				return nil, err
			}
			out = append(out, "updated metadata")
		}
		if p.limitGB != nil {
			if cu.q == nil {
				return &provider.ApplyResult{Applied: len(out) > 0, Output: out}, provider.Business("project has no quota record")
			}
			if code, err := c.Do(ctx, "PUT", fmt.Sprintf("%s/quotas/%d", api, cu.q.ID), map[string]any{"hard": map[string]any{"storage": bytesOf(*p.limitGB)}}, nil); err != nil || code != 200 {
				if err == nil {
					err = provider.Business("Harbor answered %d", code)
				}
				return &provider.ApplyResult{Applied: len(out) > 0, Output: out}, err
			}
			out = append(out, "updated quota")
		}
		return &provider.ApplyResult{Applied: true, Output: out}, nil
	case "harbor.delete_project":
		if cu.pr == nil {
			return &provider.ApplyResult{Applied: false, Output: []string{"project already absent"}}, nil
		}
		if cu.pr.RepoCount > 0 {
			return nil, provider.Business("project now holds %d repositories; refusing", cu.pr.RepoCount)
		}
		if code, err := c.Do(ctx, "DELETE", path, nil, nil); err != nil || code != 200 {
			if err == nil {
				err = provider.Business("Harbor answered %d", code)
			}
			return nil, err
		}
		return &provider.ApplyResult{Applied: true, Output: []string{"deleted project " + p.name}}, nil
	}
	return nil, provider.Business("unknown operation")
}

// Verify reads the project back.
func (pv *Provider) Verify(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	p, err := parse(r)
	if err != nil {
		return nil, err
	}
	c, err := client(cn)
	if err != nil {
		return nil, err
	}
	cu, err := read(ctx, c, p.name)
	if err != nil {
		return nil, err
	}
	var checks []provider.Check
	if r.Operation == "harbor.delete_project" {
		checks = append(checks, provider.Check{Name: "project is gone", Passed: cu.pr == nil})
	} else {
		checks = append(checks, provider.Check{Name: "project exists", Passed: cu.pr != nil})
		if cu.pr != nil {
			d := p.diff(cu)
			checks = append(checks, provider.Check{Name: "settings match", Passed: len(d) == 0, Detail: fmt.Sprint(d)})
		}
	}
	out := provider.Verified
	for _, ch := range checks {
		if !ch.Passed {
			out = provider.VerifyFailed
		}
	}
	return &provider.VerifyResult{Outcome: out, Checks: checks}, nil
}
