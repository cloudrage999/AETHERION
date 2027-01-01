// Package grafana is the first-party Grafana provider. It discovers folders, dashboards and
// data sources, and manages dashboards as code: upsert from a JSON model (plan shows whether
// the content changes) and delete, both verified by reading the dashboard back.
package grafana

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/restclient"
)

// Name is the provider identifier.
const Name = "grafana"

// Provider implements provider.Provider for Grafana.
type Provider struct{}

// New returns a provider.
func New() *Provider { return &Provider{} }

var uidRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,40}$`)

func client(cn provider.Connection) (*restclient.Client, error) {
	c, err := restclient.New(provider.StringParam(cn.Config, "url"), provider.BoolParam(cn.Config, "allow_http", false))
	if err != nil {
		return nil, err
	}
	if u := provider.StringParam(cn.Config, "user"); u != "" {
		c.User, c.Pass = u, cn.Secret
	} else {
		c.Bearer = cn.Secret
	}
	return c, nil
}

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	uid := provider.ParamSpec{Name: "uid", Type: "string", Required: true}
	return provider.Capabilities{
		Name: Name, DisplayName: "Grafana", Category: "observability", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"Grafana 11.3"}, Discover: provider.Supported,
		Config: []provider.ParamSpec{{Name: "url", Type: "string", Required: true}, {Name: "user", Type: "string", Description: "Basic-auth user; leave empty to use the secret as a service account token"},
			{Name: "allow_http", Type: "bool", Default: false}},
		SecretHint: "A service account token (preferred) or the basic-auth password, stored as a secret reference.",
		Operations: []provider.OperationSpec{
			{Name: "grafana.upsert_dashboard", Title: "Create or update dashboard", Support: provider.Supported, BaseRisk: "low", Idempotent: true, PlanExact: true,
				Description: "Writes a dashboard JSON model under a fixed uid, optionally in a folder. The plan compares a content hash with the live dashboard.",
				Rollback:    "Grafana keeps dashboard versions; restore the previous version recorded in the plan facts",
				Params: []provider.ParamSpec{uid, {Name: "title", Type: "string", Required: true}, {Name: "folder_uid", Type: "string"},
					{Name: "model", Type: "object", Description: "Dashboard JSON (panels, templating, ...); id, uid, title and version are set by AETHERION"}}},
			{Name: "grafana.delete_dashboard", Title: "Delete dashboard", Support: provider.Supported, BaseRisk: "medium", Destructive: true, Idempotent: true, PlanExact: true,
				Description: "Deletes a dashboard by uid.", Rollback: "re-create from the model captured in the plan facts", Params: []provider.ParamSpec{uid}},
		},
		Limitations: []string{"Alert rules are copied only by monitoring migrations; users, teams and permissions are not managed.", "Library panels are not resolved.", "Discovery is bounded to 1000 dashboards."},
		CatalogIDs:  []string{"CAP-INT-034", "CAP-MIG-029"},
	}
}

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := client(provider.Connection{Config: m})
	return err
}

// Health reads /api/health and an authenticated endpoint.
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	c, err := client(cn)
	if err != nil {
		return err
	}
	if _, err := c.Do(ctx, "GET", "/api/health", nil, nil); err != nil {
		return err
	}
	_, err = c.Do(ctx, "GET", "/api/search?limit=1", nil, nil)
	return err
}

// Discover lists folders, dashboards and data sources.
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	c, err := client(cn)
	if err != nil {
		return nil, err
	}
	var h struct {
		Version string `json:"version"`
	}
	if _, err := c.Do(ctx, "GET", "/api/health", nil, &h); err != nil {
		return nil, err
	}
	u, _ := url.Parse(c.Base)
	root := "grafana://" + u.Host
	o := &provider.Observation{ObservedAt: time.Now().UTC()}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "grafana.instance", Name: u.Host, ProviderRef: root, Attrs: map[string]any{"version": h.Version}})
	var ds []struct {
		UID, Name, Type, URL string
		IsDefault            bool `json:"isDefault"`
	}
	if _, err := c.Do(ctx, "GET", "/api/datasources", nil, &ds); err != nil {
		o.NotRead("data sources not readable (needs datasources:read)", provider.Scope{Type: "grafana.datasource"})
	}
	for _, d := range ds {
		ref := root + "/datasource/" + d.UID
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "grafana.datasource", Name: d.Name, ProviderRef: ref,
			Attrs: map[string]any{"type": d.Type, "url": d.URL, "default": d.IsDefault}})
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: root, DstRef: ref, Type: "contains", Method: provider.MethodObservedConfig, Confidence: 1})
	}
	var hits []struct {
		UID, Title, Type, URL string
		FolderUID             string   `json:"folderUid"`
		FolderTitle           string   `json:"folderTitle"`
		Tags                  []string `json:"tags"`
	}
	if _, err := c.Do(ctx, "GET", "/api/search?limit=1000", nil, &hits); err != nil {
		return nil, err
	}
	if len(hits) >= 1000 {
		o.NotRead("dashboards discovered for the first 1000 only", provider.Scope{Type: "grafana.dashboard"}, provider.Scope{Type: "grafana.folder"})
	}
	for _, x := range hits {
		typ := "grafana.dashboard"
		if x.Type == "dash-folder" {
			typ = "grafana.folder"
		}
		ref := root + "/" + typ[len("grafana."):] + "/" + x.UID
		o.Entities = append(o.Entities, provider.EntityObservation{Type: typ, Name: x.Title, ProviderRef: ref,
			Attrs: map[string]any{"uid": x.UID, "folder": x.FolderTitle, "tags": x.Tags}})
		parent := root
		if x.FolderUID != "" {
			parent = root + "/folder/" + x.FolderUID
		}
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: parent, DstRef: ref, Type: "contains", Method: provider.MethodObservedConfig, Confidence: 1})
	}
	return o, nil
}

type dashboard struct {
	Dashboard map[string]any `json:"dashboard"`
	Meta      struct {
		FolderUID string `json:"folderUid"`
		Version   int    `json:"version"`
	} `json:"meta"`
}

func get(ctx context.Context, c *restclient.Client, uid string) (*dashboard, error) {
	var d dashboard
	code, err := c.Do(ctx, "GET", "/api/dashboards/uid/"+uid, nil, &d)
	if err != nil {
		return nil, err
	}
	if code == 404 {
		return nil, nil
	}
	return &d, nil
}

// titleClash returns the uid of another dashboard with the same title in the same folder.
// Grafana's save with overwrite matches on title too, so saving would silently replace that
// other dashboard instead of creating this one.
func titleClash(ctx context.Context, c *restclient.Client, title, folder, uid string) (string, error) {
	var hits []struct {
		UID       string `json:"uid"`
		Title     string `json:"title"`
		FolderUID string `json:"folderUid"`
	}
	if _, err := c.Do(ctx, "GET", "/api/search?type=dash-db&limit=5000&query="+url.QueryEscape(title), nil, &hits); err != nil {
		return "", err
	}
	for _, h := range hits {
		if h.Title == title && h.FolderUID == folder && h.UID != uid {
			return h.UID, nil
		}
	}
	return "", nil
}

// desired builds the dashboard model AETHERION will write.
func desired(r provider.ChangeRequest) (map[string]any, string, error) {
	uid, title := provider.StringParam(r.Params, "uid"), provider.StringParam(r.Params, "title")
	if !uidRe.MatchString(uid) || title == "" || len(title) > 200 {
		return nil, "", provider.Business("uid (letters, digits, _ -; max 40) and title are required")
	}
	m := map[string]any{}
	if raw, ok := r.Params["model"].(map[string]any); ok {
		for k, v := range raw {
			m[k] = v
		}
	}
	delete(m, "id")
	delete(m, "version")
	m["uid"], m["title"] = uid, title
	if _, ok := m["panels"]; !ok {
		m["panels"] = []any{}
	}
	return m, uid, nil
}

// contentHash ignores fields Grafana manages itself.
func contentHash(m map[string]any) string {
	cp := map[string]any{}
	for k, v := range m {
		switch k {
		case "id", "version", "iteration":
			continue
		}
		cp[k] = v
	}
	b, _ := json.Marshal(cp) // map keys are sorted by encoding/json
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// normalize round-trips through JSON so numbers and nesting compare like Grafana's output.
func normalize(m map[string]any) map[string]any {
	b, _ := json.Marshal(m)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	return out
}

// matches compares only the keys AETHERION writes, so defaults Grafana adds do not cause drift.
func matches(want, live map[string]any) bool {
	sub := map[string]any{}
	for k := range want {
		sub[k] = live[k]
	}
	return contentHash(normalize(want)) == contentHash(normalize(sub))
}

// Plan compares the desired model with the live one.
func (p *Provider) Plan(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	c, err := client(cn)
	if err != nil {
		return nil, err
	}
	switch r.Operation {
	case "grafana.upsert_dashboard":
		want, uid, err := desired(r)
		if err != nil {
			return nil, err
		}
		folder := provider.StringParam(r.Params, "folder_uid")
		if folder != "" && !uidRe.MatchString(folder) {
			return nil, provider.Business("folder_uid is not valid")
		}
		live, err := get(ctx, c, uid)
		if err != nil {
			return nil, err
		}
		ref := "grafana:dashboard/" + uid
		if other, err := titleClash(ctx, c, want["title"].(string), folder, uid); err != nil {
			return nil, err
		} else if other != "" {
			return nil, provider.Business("dashboard %s already has the title %q in this folder; Grafana would overwrite it instead of saving %s", other, want["title"], uid)
		}
		pl := &provider.Plan{Exact: true, TargetRef: ref, Facts: map[string]any{"content_hash": contentHash(normalize(want))}}
		if live == nil {
			pl.Changes = []provider.PlannedChange{{Action: "create", Type: "grafana.dashboard", ProviderRef: ref, Detail: want["title"].(string)}}
			return pl, nil
		}
		pl.Facts["previous_version"] = live.Meta.Version
		if matches(want, live.Dashboard) && live.Meta.FolderUID == folder {
			pl.Noop = true
			pl.Changes = []provider.PlannedChange{{Action: "noop", Type: "grafana.dashboard", ProviderRef: ref}}
			return pl, nil
		}
		pl.Changes = []provider.PlannedChange{{Action: "update", Type: "grafana.dashboard", ProviderRef: ref, Detail: fmt.Sprintf("version %d -> %d", live.Meta.Version, live.Meta.Version+1)}}
		return pl, nil
	case "grafana.delete_dashboard":
		uid := provider.StringParam(r.Params, "uid")
		if !uidRe.MatchString(uid) {
			return nil, provider.Business("uid is not valid")
		}
		live, err := get(ctx, c, uid)
		if err != nil {
			return nil, err
		}
		ref := "grafana:dashboard/" + uid
		if live == nil {
			return &provider.Plan{Exact: true, Noop: true, TargetRef: ref, Changes: []provider.PlannedChange{{Action: "noop", Type: "grafana.dashboard", ProviderRef: ref}}}, nil
		}
		return &provider.Plan{Exact: true, TargetRef: ref, Facts: map[string]any{"model": live.Dashboard, "previous_version": live.Meta.Version},
			Warnings: []string{"the dashboard is removed for everyone; the plan keeps its model for re-creation"},
			Changes:  []provider.PlannedChange{{Action: "delete", Type: "grafana.dashboard", ProviderRef: ref, Detail: fmt.Sprint(live.Dashboard["title"])}}}, nil
	}
	return nil, provider.Business("unknown operation %q", r.Operation)
}

// Apply writes or deletes the dashboard.
func (p *Provider) Apply(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	c, err := client(cn)
	if err != nil {
		return nil, err
	}
	switch r.Operation {
	case "grafana.upsert_dashboard":
		want, uid, err := desired(r)
		if err != nil {
			return nil, err
		}
		var out struct {
			Version int    `json:"version"`
			Status  string `json:"status"`
		}
		body := map[string]any{"dashboard": want, "overwrite": true, "message": "saved by AETHERION"}
		f := provider.StringParam(r.Params, "folder_uid")
		if f != "" {
			body["folderUid"] = f
		}
		if other, err := titleClash(ctx, c, want["title"].(string), f, uid); err != nil {
			return nil, err
		} else if other != "" {
			return nil, provider.Business("dashboard %s already has the title %q in this folder; refusing to overwrite it", other, want["title"])
		}
		if _, err := c.Do(ctx, "POST", "/api/dashboards/db", body, &out); err != nil {
			return nil, err
		}
		return &provider.ApplyResult{Applied: true, Output: []string{fmt.Sprintf("dashboard %s saved (version %d)", uid, out.Version)}}, nil
	case "grafana.delete_dashboard":
		uid := provider.StringParam(r.Params, "uid")
		if !uidRe.MatchString(uid) {
			return nil, provider.Business("uid is not valid")
		}
		if _, err := c.Do(ctx, "DELETE", "/api/dashboards/uid/"+uid, nil, nil); err != nil {
			return nil, err
		}
		return &provider.ApplyResult{Applied: true, Output: []string{"dashboard " + uid + " deleted"}}, nil
	}
	return nil, provider.Business("unknown operation %q", r.Operation)
}

// Verify reads the dashboard back.
func (p *Provider) Verify(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	c, err := client(cn)
	if err != nil {
		return nil, err
	}
	uid := provider.StringParam(r.Params, "uid")
	live, err := get(ctx, c, uid)
	if err != nil {
		return nil, err
	}
	var ok bool
	var detail string
	switch r.Operation {
	case "grafana.upsert_dashboard":
		want, _, err := desired(r)
		if err != nil {
			return nil, err
		}
		ok = live != nil && matches(want, live.Dashboard) && live.Meta.FolderUID == provider.StringParam(r.Params, "folder_uid")
		detail = "dashboard content matches the requested model"
	case "grafana.delete_dashboard":
		ok, detail = live == nil, "dashboard is absent"
	default:
		return nil, provider.Business("unknown operation %q", r.Operation)
	}
	out := provider.Verified
	if !ok {
		out = provider.VerifyFailed
	}
	return &provider.VerifyResult{Outcome: out, Checks: []provider.Check{{Name: detail, Passed: ok}}}, nil
}
