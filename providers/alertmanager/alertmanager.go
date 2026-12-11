// Package alertmanager is the first-party Prometheus Alertmanager provider. It discovers the
// cluster, receivers, firing alerts and silences, and creates or expires silences with
// verification. Silences are how AETHERION mutes alerts during a planned change window.
package alertmanager

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/restclient"
)

// Name is the provider identifier.
const Name = "alertmanager"

// Provider implements provider.Provider for Alertmanager.
type Provider struct{}

// New returns a provider.
func New() *Provider { return &Provider{} }

// MaxSilence bounds how long a silence may last; long silences hide real incidents.
const MaxSilence = 7 * 24 * time.Hour

var (
	labelRe = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]{0,99}$`)
	idRe    = regexp.MustCompile(`^[a-f0-9-]{36}$`)
)

func client(cn provider.Connection) (*restclient.Client, error) {
	c, err := restclient.New(provider.StringParam(cn.Config, "url"), provider.BoolParam(cn.Config, "allow_http", false))
	if err != nil {
		return nil, err
	}
	if u := provider.StringParam(cn.Config, "user"); u != "" {
		c.User, c.Pass = u, cn.Secret
	} else if cn.Secret != "" {
		c.Bearer = cn.Secret
	}
	return c, nil
}

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	return provider.Capabilities{
		Name: Name, DisplayName: "Alertmanager", Category: "observability", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"Alertmanager 0.27"}, Discover: provider.Supported,
		Config: []provider.ParamSpec{{Name: "url", Type: "string", Required: true}, {Name: "user", Type: "string", Description: "Basic-auth user when Alertmanager sits behind a proxy"},
			{Name: "allow_http", Type: "bool", Default: false}},
		SecretHint: "Optional password or bearer token of a fronting proxy, stored as a secret reference.",
		Operations: []provider.OperationSpec{
			{Name: "alertmanager.create_silence", Title: "Silence alerts", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "Creates a silence for the given equality matchers (for example service=checkout) for at most 7 days. An active silence with the same matchers and comment makes the plan a noop. The plan lists the alerts that will be muted.",
				Rollback:    "alertmanager.expire_silence with the id in the apply output",
				Params: []provider.ParamSpec{{Name: "matchers", Type: "object", Required: true, Description: "label -> exact value"},
					{Name: "duration_minutes", Type: "int", Required: true}, {Name: "comment", Type: "string", Required: true}, {Name: "created_by", Type: "string", Default: "aetherion"}}},
			{Name: "alertmanager.expire_silence", Title: "Expire silence", Support: provider.Supported, BaseRisk: "low", Idempotent: true, PlanExact: true,
				Description: "Expires a silence so the alerts it muted notify again.", Rollback: "create the silence again",
				Params: []provider.ParamSpec{{Name: "id", Type: "string", Required: true}}},
		},
		Limitations: []string{"Only equality matchers; regex and negative matchers are refused.", "Routing configuration and receivers are read-only.", "Inhibition rules are not evaluated."},
		CatalogIDs:  []string{"CAP-INT-039"},
	}
}

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := client(provider.Connection{Config: m})
	return err
}

type status struct {
	Cluster struct {
		Status string `json:"status"`
		Peers  []any  `json:"peers"`
	} `json:"cluster"`
	VersionInfo map[string]string `json:"versionInfo"`
	Uptime      string            `json:"uptime"`
}

// Health reads /api/v2/status.
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	c, err := client(cn)
	if err != nil {
		return err
	}
	code, err := c.Do(ctx, "GET", "/api/v2/status", nil, nil)
	if err == nil && code == 404 {
		return provider.Permanent("not an Alertmanager v2 API", nil)
	}
	return err
}

type matcher struct {
	Name    string `json:"name"`
	Value   string `json:"value"`
	IsRegex bool   `json:"isRegex"`
	IsEqual bool   `json:"isEqual"`
}

type silence struct {
	ID        string    `json:"id,omitempty"`
	Matchers  []matcher `json:"matchers"`
	StartsAt  time.Time `json:"startsAt"`
	EndsAt    time.Time `json:"endsAt"`
	CreatedBy string    `json:"createdBy"`
	Comment   string    `json:"comment"`
	Status    *struct {
		State string `json:"state"`
	} `json:"status,omitempty"`
}

type alert struct {
	Labels      map[string]string `json:"labels"`
	Fingerprint string            `json:"fingerprint"`
	StartsAt    time.Time         `json:"startsAt"`
	Status      struct {
		State      string   `json:"state"`
		SilencedBy []string `json:"silencedBy"`
	} `json:"status"`
	Receivers []struct {
		Name string `json:"name"`
	} `json:"receivers"`
}

// Discover reads status, receivers, alerts and silences.
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	c, err := client(cn)
	if err != nil {
		return nil, err
	}
	var st status
	if _, err := c.Do(ctx, "GET", "/api/v2/status", nil, &st); err != nil {
		return nil, err
	}
	u, _ := url.Parse(c.Base)
	root := "alertmanager://" + u.Host
	o := &provider.Observation{ObservedAt: time.Now().UTC()}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "alertmanager.instance", Name: u.Host, ProviderRef: root,
		Attrs: map[string]any{"version": st.VersionInfo["version"], "cluster": st.Cluster.Status}, ObservedState: map[string]any{"peers": len(st.Cluster.Peers)}})
	var recv []struct {
		Name string `json:"name"`
	}
	_, _ = c.Do(ctx, "GET", "/api/v2/receivers", nil, &recv)
	for _, r := range recv {
		ref := root + "/receiver/" + r.Name
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "alertmanager.receiver", Name: r.Name, ProviderRef: ref})
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: root, DstRef: ref, Type: "contains", Method: provider.MethodObservedConfig, Confidence: 1})
	}
	var alerts []alert
	if _, err := c.Do(ctx, "GET", "/api/v2/alerts", nil, &alerts); err != nil {
		return nil, err
	}
	for _, a := range alerts {
		ref := root + "/alert/" + a.Fingerprint
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "alertmanager.alert", Name: a.Labels["alertname"], ProviderRef: ref,
			Attrs: map[string]any{"labels": a.Labels, "starts_at": a.StartsAt}, ObservedState: map[string]any{"state": a.Status.State, "silenced_by": a.Status.SilencedBy}})
		for _, r := range a.Receivers {
			o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: ref, DstRef: root + "/receiver/" + r.Name, Type: "notifies", Method: provider.MethodObservedRuntime, Confidence: 1})
		}
	}
	var sil []silence
	if _, err := c.Do(ctx, "GET", "/api/v2/silences", nil, &sil); err != nil {
		return nil, err
	}
	for _, s := range sil {
		if s.Status == nil || s.Status.State == "expired" {
			continue
		}
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "alertmanager.silence", Name: matchString(s.Matchers), ProviderRef: root + "/silence/" + s.ID,
			Attrs: map[string]any{"comment": s.Comment, "created_by": s.CreatedBy, "ends_at": s.EndsAt}, ObservedState: map[string]any{"state": s.Status.State}})
	}
	return o, nil
}

func matchString(ms []matcher) string {
	parts := make([]string, 0, len(ms))
	for _, m := range ms {
		op := "="
		switch {
		case m.IsRegex && m.IsEqual:
			op = "=~"
		case m.IsRegex:
			op = "!~"
		case !m.IsEqual:
			op = "!="
		}
		parts = append(parts, m.Name+op+fmt.Sprintf("%q", m.Value))
	}
	sort.Strings(parts)
	return "{" + strings.Join(parts, ",") + "}"
}

func parseSilence(r provider.ChangeRequest) (silence, time.Duration, error) {
	raw, _ := r.Params["matchers"].(map[string]any)
	if len(raw) == 0 || len(raw) > 20 {
		return silence{}, 0, provider.Business("matchers must name 1 to 20 labels")
	}
	var s silence
	for k, v := range raw {
		val, ok := v.(string)
		if !labelRe.MatchString(k) || !ok || val == "" || len(val) > 200 {
			return silence{}, 0, provider.Business("matcher %q must be a label name with a non-empty exact value", k)
		}
		s.Matchers = append(s.Matchers, matcher{Name: k, Value: val, IsEqual: true})
	}
	sort.Slice(s.Matchers, func(i, j int) bool { return s.Matchers[i].Name < s.Matchers[j].Name })
	d := time.Duration(provider.IntParam(r.Params, "duration_minutes", 0)) * time.Minute
	if d <= 0 || d > MaxSilence {
		return silence{}, 0, provider.Business("duration_minutes must be between 1 and %d", int(MaxSilence.Minutes()))
	}
	s.Comment = strings.TrimSpace(provider.StringParam(r.Params, "comment"))
	if s.Comment == "" || len(s.Comment) > 500 {
		return silence{}, 0, provider.Business("a comment explaining the silence is required")
	}
	s.CreatedBy = provider.StringParam(r.Params, "created_by")
	if s.CreatedBy == "" {
		s.CreatedBy = "aetherion"
	}
	return s, d, nil
}

func (c *silenceFinder) find(ctx context.Context, want silence) (*silence, error) {
	var sil []silence
	if _, err := c.Do(ctx, "GET", "/api/v2/silences", nil, &sil); err != nil {
		return nil, err
	}
	key := matchString(want.Matchers)
	for i, s := range sil {
		if s.Status != nil && s.Status.State == "active" && matchString(s.Matchers) == key && s.Comment == want.Comment {
			return &sil[i], nil
		}
	}
	return nil, nil
}

type silenceFinder struct{ *restclient.Client }

func (c *silenceFinder) byID(ctx context.Context, id string) (*silence, error) {
	var s silence
	code, err := c.Do(ctx, "GET", "/api/v2/silence/"+id, nil, &s)
	if err != nil || code == 404 {
		return nil, err
	}
	return &s, nil
}

// muted lists alerts the matchers would silence.
func muted(ctx context.Context, c *restclient.Client, ms []matcher) ([]string, error) {
	q := url.Values{}
	for _, m := range ms {
		q.Add("filter", fmt.Sprintf("%s=%q", m.Name, m.Value))
	}
	var alerts []alert
	if _, err := c.Do(ctx, "GET", "/api/v2/alerts?"+q.Encode(), nil, &alerts); err != nil {
		return nil, err
	}
	out := []string{}
	for _, a := range alerts {
		out = append(out, a.Labels["alertname"]+" "+a.Fingerprint)
	}
	return out, nil
}

// Plan describes the silence or the expiry.
func (p *Provider) Plan(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	rc, err := client(cn)
	if err != nil {
		return nil, err
	}
	c := &silenceFinder{rc}
	switch r.Operation {
	case "alertmanager.create_silence":
		s, d, err := parseSilence(r)
		if err != nil {
			return nil, err
		}
		ref := "alertmanager:silence" + matchString(s.Matchers)
		if ex, err := c.find(ctx, s); err != nil {
			return nil, err
		} else if ex != nil {
			return &provider.Plan{Exact: true, Noop: true, TargetRef: ref, Facts: map[string]any{"silence_id": ex.ID},
				Changes: []provider.PlannedChange{{Action: "noop", Type: "alertmanager.silence", ProviderRef: ref}}}, nil
		}
		alerts, err := muted(ctx, rc, s.Matchers)
		if err != nil {
			return nil, err
		}
		pl := &provider.Plan{Exact: true, TargetRef: ref, Facts: map[string]any{"muted_alerts": alerts, "duration": d.String()},
			Changes: []provider.PlannedChange{{Action: "create", Type: "alertmanager.silence", ProviderRef: ref, Detail: fmt.Sprintf("%s for %s", matchString(s.Matchers), d)}}}
		if len(alerts) > 0 {
			pl.Warnings = append(pl.Warnings, fmt.Sprintf("%d firing alert(s) will stop notifying", len(alerts)))
		}
		if d > 24*time.Hour {
			pl.Warnings = append(pl.Warnings, "silences longer than a day often outlive the reason for them")
		}
		return pl, nil
	case "alertmanager.expire_silence":
		id := provider.StringParam(r.Params, "id")
		if !idRe.MatchString(id) {
			return nil, provider.Business("id must be a silence id")
		}
		s, err := c.byID(ctx, id)
		if err != nil {
			return nil, err
		}
		ref := "alertmanager:silence/" + id
		if s == nil {
			return nil, provider.WithCode(provider.Business("silence %s does not exist", id), provider.CodeNotFound)
		}
		if s.Status != nil && s.Status.State == "expired" {
			return &provider.Plan{Exact: true, Noop: true, TargetRef: ref, Changes: []provider.PlannedChange{{Action: "noop", Type: "alertmanager.silence", ProviderRef: ref}}}, nil
		}
		return &provider.Plan{Exact: true, TargetRef: ref, Facts: map[string]any{"matchers": matchString(s.Matchers), "comment": s.Comment},
			Changes: []provider.PlannedChange{{Action: "delete", Type: "alertmanager.silence", ProviderRef: ref, Detail: matchString(s.Matchers)}}}, nil
	}
	return nil, provider.Business("unknown operation %q", r.Operation)
}

// Apply creates or expires the silence.
func (p *Provider) Apply(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	rc, err := client(cn)
	if err != nil {
		return nil, err
	}
	c := &silenceFinder{rc}
	switch r.Operation {
	case "alertmanager.create_silence":
		s, d, err := parseSilence(r)
		if err != nil {
			return nil, err
		}
		if ex, err := c.find(ctx, s); err != nil {
			return nil, err
		} else if ex != nil {
			return &provider.ApplyResult{Applied: false, Output: []string{"silence " + ex.ID + " already active"}}, nil
		}
		s.StartsAt = time.Now().UTC()
		s.EndsAt = s.StartsAt.Add(d)
		var out struct {
			SilenceID string `json:"silenceID"`
		}
		if _, err := rc.Do(ctx, "POST", "/api/v2/silences", s, &out); err != nil {
			return nil, err
		}
		return &provider.ApplyResult{Applied: true, Output: []string{"silence " + out.SilenceID + " until " + s.EndsAt.Format(time.RFC3339)}}, nil
	case "alertmanager.expire_silence":
		id := provider.StringParam(r.Params, "id")
		if !idRe.MatchString(id) {
			return nil, provider.Business("id must be a silence id")
		}
		if _, err := rc.Do(ctx, "DELETE", "/api/v2/silence/"+id, nil, nil); err != nil {
			return nil, err
		}
		return &provider.ApplyResult{Applied: true, Output: []string{"silence " + id + " expired"}}, nil
	}
	return nil, provider.Business("unknown operation %q", r.Operation)
}

// Verify reads silences back.
func (p *Provider) Verify(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	rc, err := client(cn)
	if err != nil {
		return nil, err
	}
	c := &silenceFinder{rc}
	var ok bool
	var name, detail string
	switch r.Operation {
	case "alertmanager.create_silence":
		s, _, err := parseSilence(r)
		if err != nil {
			return nil, err
		}
		ex, err := c.find(ctx, s)
		if err != nil {
			return nil, err
		}
		name, ok = "an active silence matches", ex != nil
		if ok {
			detail = ex.ID + " until " + ex.EndsAt.Format(time.RFC3339)
		}
	case "alertmanager.expire_silence":
		s, err := c.byID(ctx, provider.StringParam(r.Params, "id"))
		if err != nil {
			return nil, err
		}
		name, ok = "the silence is expired", s == nil || (s.Status != nil && s.Status.State == "expired")
	default:
		return nil, provider.Business("unknown operation %q", r.Operation)
	}
	out := provider.Verified
	if !ok {
		out = provider.VerifyFailed
	}
	return &provider.VerifyResult{Outcome: out, Checks: []provider.Check{{Name: name, Passed: ok, Detail: detail}}}, nil
}
