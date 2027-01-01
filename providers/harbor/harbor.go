// Package harbor is the first-party Harbor provider (CAP-INT-030). It discovers the registry's
// projects with their policies and storage quotas, repositories, artifacts with tags and
// vulnerability scan summaries, and robot accounts (names, scopes and expiry, never secrets),
// and manages projects through the change pipeline: create with a quota, change visibility,
// scan and pull policies, and delete an empty project. It speaks Harbor's REST API v2.0.
package harbor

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
const Name = "harbor"

const api = "/api/v2.0"

// Provider implements provider.Provider for Harbor.
type Provider struct{}

// New returns a provider.
func New() *Provider { return &Provider{} }

var (
	projectRe  = regexp.MustCompile(`^[a-z0-9]+(?:[._-][a-z0-9]+)*$`)
	severities = []string{"none", "low", "medium", "high", "critical"}
)

func client(cn provider.Connection) (*restclient.Client, error) {
	c, err := restclient.New(provider.StringParam(cn.Config, "url"), provider.BoolParam(cn.Config, "allow_http", false))
	if err != nil {
		return nil, err
	}
	c.User, c.Pass = provider.StringParam(cn.Config, "user"), cn.Secret
	if c.User == "" {
		return nil, provider.Permanent("user is required (an administrator, or a robot account such as robot$aetherion)", nil)
	}
	return c, nil
}

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	name := provider.ParamSpec{Name: "name", Type: "string", Required: true, Description: "Project name (lowercase letters, digits, . _ -)"}
	policy := []provider.ParamSpec{name, {Name: "public", Type: "bool", Description: "Anyone may pull"},
		{Name: "auto_scan", Type: "bool", Description: "Scan artifacts on push"},
		{Name: "prevent_vulnerable", Type: "bool", Description: "Refuse pulls of artifacts at or above severity"},
		{Name: "severity", Type: "string", Description: "none, low, medium, high or critical"},
		{Name: "storage_limit_gb", Type: "int", Description: "Storage quota in GiB; -1 is unlimited"}}
	return provider.Capabilities{
		Name: Name, DisplayName: "Harbor", Category: "artifacts", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"Harbor 2.12.2 (database auth, without Trivy)"}, Discover: provider.Supported,
		Config: []provider.ParamSpec{{Name: "url", Type: "string", Required: true}, {Name: "user", Type: "string", Required: true},
			{Name: "allow_http", Type: "bool", Default: false}, {Name: "projects", Type: "string_list", Description: "Limit discovery to these projects"}},
		SecretHint: "The password of the user (or the secret of a robot account), stored as a secret reference.",
		Operations: []provider.OperationSpec{
			{Name: "harbor.create_project", Title: "Create project", Support: provider.Supported, BaseRisk: "low", Idempotent: true, PlanExact: true,
				Description: "Creates a project with its visibility, scan and pull policies and storage quota.", Rollback: "harbor.delete_project while it is empty",
				Undo: provider.UndoBy("harbor.delete_project", "name"), Params: policy},
			{Name: "harbor.set_project_policy", Title: "Change project policy", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "Changes the given project settings only; the plan records the previous values. Making a project public is high risk.",
				Rollback:    "set the previous values recorded in the plan", Params: policy},
			{Name: "harbor.delete_project", Title: "Delete empty project", Support: provider.Supported, BaseRisk: "high", Destructive: true, Idempotent: true, PlanExact: true,
				Description: "Deletes a project that holds no repositories; never deletes images.", Rollback: "harbor.create_project with the recorded settings", Params: []provider.ParamSpec{name}},
		},
		Limitations: []string{"Replication rules, retention and immutability rules, proxy caches, members and robot account creation are discovered or left alone, not managed.",
			"Discovery reads the first 100 projects, 100 repositories per project and 50 artifacts per repository.",
			"Vulnerability summaries appear only when Harbor has a scanner; the test server has none.",
			"Tested against Harbor 2.12.2 with database authentication; OIDC and LDAP modes are untested."},
		CatalogIDs: []string{"CAP-INT-030"},
	}
}

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := client(provider.Connection{Config: m, Secret: "x"})
	return err
}

// Health reads the system information and health.
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	c, err := client(cn)
	if err != nil {
		return err
	}
	var h struct {
		Status string `json:"status"`
	}
	if _, err := c.Do(ctx, "GET", api+"/health", nil, &h); err != nil {
		return err
	}
	if h.Status != "healthy" {
		return provider.WithCode(provider.Transient("Harbor reports "+h.Status, nil), provider.CodeUnavailable)
	}
	// The credentials must work too: the current user is readable only when signed in.
	if code, err := c.Do(ctx, "GET", api+"/users/current", nil, nil); err != nil || code != 200 {
		if err == nil {
			err = provider.WithCode(provider.Permanent(fmt.Sprintf("Harbor answered %d for the current user", code), nil), provider.CodeAuth)
		}
		return err
	}
	return nil
}

type project struct {
	ID         int               `json:"project_id"`
	Name       string            `json:"name"`
	Metadata   map[string]string `json:"metadata"`
	RepoCount  int               `json:"repo_count"`
	RegistryID *int              `json:"registry_id"`
	CreationAt time.Time         `json:"creation_time"`
}

type quota struct {
	ID   int `json:"id"`
	Hard struct {
		Storage int64 `json:"storage"`
	} `json:"hard"`
	Used struct {
		Storage int64 `json:"storage"`
	} `json:"used"`
}

func getProject(ctx context.Context, c *restclient.Client, name string) (*project, error) {
	var p project
	code, err := c.Do(ctx, "GET", api+"/projects/"+url.PathEscape(name), nil, &p)
	if err != nil {
		return nil, err
	}
	if code == 404 || code == 403 && p.Name == "" {
		return nil, nil
	}
	return &p, nil
}

func projectQuota(ctx context.Context, c *restclient.Client, id int) (*quota, error) {
	var qs []quota
	if _, err := c.Do(ctx, "GET", fmt.Sprintf("%s/quotas?reference=project&reference_id=%d", api, id), nil, &qs); err != nil {
		return nil, err
	}
	if len(qs) == 0 {
		return nil, nil
	}
	return &qs[0], nil
}

func gb(b int64) any {
	if b < 0 {
		return -1
	}
	return float64(b) / (1 << 30)
}

// Discover reads projects, quotas, repositories, artifacts and robot accounts.
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	c, err := client(cn)
	if err != nil {
		return nil, err
	}
	var info struct {
		Version  string `json:"harbor_version"`
		AuthMode string `json:"auth_mode"`
		External string `json:"external_url"`
	}
	if _, err := c.Do(ctx, "GET", api+"/systeminfo", nil, &info); err != nil {
		return nil, err
	}
	host := strings.TrimPrefix(strings.TrimPrefix(c.Base, "https://"), "http://")
	root := "harbor://" + host
	o := &provider.Observation{ObservedAt: time.Now().UTC(), Coverage: map[string]any{"not_inspected": []string{"replication rules", "retention rules", "members"}}}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "harbor.registry", Name: host, ProviderRef: root,
		Attrs: map[string]any{"version": info.Version, "auth_mode": info.AuthMode, "external_url": info.External}, ObservedState: map[string]any{"healthy": true}})
	rel := func(a, b string) {
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: a, DstRef: b, Type: "contains", Method: provider.MethodObservedConfig, Confidence: 1})
	}
	var projects []project
	if want := provider.StringListParam(cn.Config, "projects"); len(want) > 0 {
		for _, n := range want {
			pr, err := getProject(ctx, c, n)
			if err != nil {
				return nil, err
			}
			if pr == nil {
				o.NotRead("project "+n+" not found or not visible", provider.Scope{Under: root + "/repository/" + n + "/"}, provider.Scope{Type: "harbor.project", Under: root + "/project/" + n})
				continue
			}
			projects = append(projects, *pr)
		}
	} else if _, err := c.Do(ctx, "GET", api+"/projects?page=1&page_size=100", nil, &projects); err != nil {
		return nil, err
	}
	if len(projects) == 100 {
		o.NotRead("projects discovered for the first 100 only", provider.Scope{Type: "harbor.project"}, provider.Scope{Type: "harbor.repository"})
	}
	for _, pr := range projects {
		pref := root + "/project/" + pr.Name
		state := map[string]any{"repo_count": pr.RepoCount}
		if q, err := projectQuota(ctx, c, pr.ID); err == nil && q != nil {
			state["storage_limit_gb"], state["storage_used_bytes"] = gb(q.Hard.Storage), q.Used.Storage
		}
		attrs := map[string]any{"public": pr.Metadata["public"] == "true", "auto_scan": pr.Metadata["auto_scan"] == "true",
			"prevent_vulnerable": pr.Metadata["prevent_vul"] == "true", "severity": pr.Metadata["severity"], "proxy_cache": pr.RegistryID != nil}
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "harbor.project", Name: pr.Name, ProviderRef: pref, Attrs: attrs, ObservedState: state})
		rel(root, pref)
		var repos []struct {
			Name      string    `json:"name"`
			Artifacts int       `json:"artifact_count"`
			Pulls     int       `json:"pull_count"`
			Updated   time.Time `json:"update_time"`
		}
		if _, err := c.Do(ctx, "GET", api+"/projects/"+url.PathEscape(pr.Name)+"/repositories?page=1&page_size=100", nil, &repos); err != nil {
			o.NotRead("repositories of "+pr.Name+" not readable", provider.Scope{Under: root + "/repository/" + pr.Name + "/"})
			continue
		}
		if len(repos) == 100 {
			o.NotRead("repositories of "+pr.Name+" discovered for the first 100 only", provider.Scope{Under: root + "/repository/" + pr.Name + "/"})
		}
		for _, r := range repos {
			short := strings.TrimPrefix(r.Name, pr.Name+"/")
			rref := root + "/repository/" + r.Name
			type tag struct {
				Name string `json:"name"`
			}
			var arts []struct {
				Digest   string                    `json:"digest"`
				Size     int64                     `json:"size"`
				PushTime time.Time                 `json:"push_time"`
				Tags     []tag                     `json:"tags"`
				Type     string                    `json:"type"`
				Scan     map[string]map[string]any `json:"scan_overview"`
			}
			// Repository names with slashes are escaped twice, as Harbor's API requires.
			esc := url.PathEscape(url.PathEscape(short))
			if _, err := c.Do(ctx, "GET", api+"/projects/"+url.PathEscape(pr.Name)+"/repositories/"+esc+"/artifacts?page=1&page_size=50&with_tag=true&with_scan_overview=true", nil, &arts); err != nil {
				o.Warnings = append(o.Warnings, "artifacts of "+r.Name+" not readable")
			}
			var list []map[string]any
			worst := ""
			for _, a := range arts {
				var tags []string
				for _, t := range a.Tags {
					tags = append(tags, t.Name)
				}
				entry := map[string]any{"digest": a.Digest, "size": a.Size, "pushed_at": a.PushTime, "tags": tags, "type": a.Type}
				for _, sc := range a.Scan {
					if sev, _ := sc["severity"].(string); sev != "" {
						entry["severity"] = sev
						if rank(sev) > rank(worst) {
							worst = sev
						}
					}
				}
				list = append(list, entry)
			}
			st := map[string]any{"artifact_count": r.Artifacts, "pull_count": r.Pulls}
			if worst != "" {
				st["worst_severity"] = worst
			}
			o.Entities = append(o.Entities, provider.EntityObservation{Type: "harbor.repository", Name: r.Name, ProviderRef: rref,
				Attrs: map[string]any{"project": pr.Name, "artifacts": list, "updated_at": r.Updated}, ObservedState: st})
			rel(pref, rref)
		}
	}
	var robots []struct {
		ID          int    `json:"id"`
		Name        string `json:"name"`
		Level       string `json:"level"`
		Disable     bool   `json:"disable"`
		ExpiresAt   int64  `json:"expires_at"`
		Permissions []struct {
			Kind      string `json:"kind"`
			Namespace string `json:"namespace"`
			Access    []struct {
				Resource string `json:"resource"`
				Action   string `json:"action"`
			} `json:"access"`
		} `json:"permissions"`
	}
	if code, err := c.Do(ctx, "GET", api+"/robots?page=1&page_size=100", nil, &robots); err != nil || code != 200 {
		o.NotRead("robot accounts not readable with these credentials", provider.Scope{Type: "harbor.robot"})
	} else if len(robots) == 100 {
		o.NotRead("robot accounts discovered for the first 100 only", provider.Scope{Type: "harbor.robot"})
	}
	for _, r := range robots {
		var scopes []string
		for _, pm := range r.Permissions {
			for _, a := range pm.Access {
				scopes = append(scopes, pm.Kind+":"+pm.Namespace+":"+a.Resource+":"+a.Action)
			}
		}
		exp := "never"
		if r.ExpiresAt > 0 {
			exp = time.Unix(r.ExpiresAt, 0).UTC().Format(time.RFC3339)
		}
		ref := root + "/robot/" + strconv.Itoa(r.ID)
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "harbor.robot", Name: r.Name, ProviderRef: ref,
			Attrs: map[string]any{"level": r.Level, "scopes": scopes, "expires": exp}, ObservedState: map[string]any{"disabled": r.Disable,
				"expired": r.ExpiresAt > 0 && time.Unix(r.ExpiresAt, 0).Before(time.Now())}})
		rel(root, ref)
	}
	return o, nil
}

func rank(sev string) int {
	switch strings.ToLower(sev) {
	case "none":
		return 1
	case "low":
		return 2
	case "medium":
		return 3
	case "high":
		return 4
	case "critical":
		return 5
	}
	return 0
}
