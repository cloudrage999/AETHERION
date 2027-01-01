// Package loki is the first-party Grafana Loki provider. It is read-only: it discovers log
// streams grouped by service (service_name, then job, then app) with their label sets, so
// inventory knows which services ship logs, and it runs bounded LogQL queries for evidence.
package loki

import (
	"context"
	"net/url"
	"sort"
	"strconv"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/restclient"
)

// Name is the provider identifier.
const Name = "loki"

// Provider implements provider.Provider for Loki.
type Provider struct{}

// New returns a provider.
func New() *Provider { return &Provider{} }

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
	if t := provider.StringParam(cn.Config, "tenant"); t != "" {
		c.Header = map[string]string{"X-Scope-OrgID": t}
	}
	return c, nil
}

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	return provider.Capabilities{
		Name: Name, DisplayName: "Grafana Loki", Category: "observability", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"Loki 3.2"}, Discover: provider.SupportedWithLimits,
		Config: []provider.ParamSpec{{Name: "url", Type: "string", Required: true}, {Name: "user", Type: "string"}, {Name: "tenant", Type: "string", Description: "X-Scope-OrgID for multi-tenant Loki"},
			{Name: "lookback_minutes", Type: "int", Default: 60}, {Name: "allow_http", Type: "bool", Default: false}},
		SecretHint: "Optional password (with user) or bearer token, stored as a secret reference.",
		Limitations: []string{"Read-only: retention, deletes and rules are not managed.", "Streams are discovered within the lookback window only (default 60 minutes) and capped at 5000 series.",
			"Log lines are never stored in inventory; queries return at most 100 lines."},
		CatalogIDs: []string{"CAP-INT-035"},
	}
}

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := client(provider.Connection{Config: m})
	return err
}

// Health calls the labels endpoint (which needs a working query path, unlike /ready).
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	c, err := client(cn)
	if err != nil {
		return err
	}
	code, err := c.Do(ctx, "GET", "/loki/api/v1/labels", nil, nil)
	if err == nil && code == 404 {
		return provider.Permanent("not a Loki API", nil)
	}
	return err
}

func serviceOf(l map[string]string) string {
	for _, k := range []string{"service_name", "job", "app"} {
		if v := l[k]; v != "" && v != "unknown_service" {
			return v
		}
	}
	return ""
}

// Discover groups series by service.
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	c, err := client(cn)
	if err != nil {
		return nil, err
	}
	look := time.Duration(provider.IntParam(cn.Config, "lookback_minutes", 60)) * time.Minute
	now := time.Now()
	q := url.Values{"match[]": {`{service_name=~".+"}`, `{job=~".+"}`, `{app=~".+"}`},
		"start": {strconv.FormatInt(now.Add(-look).UnixNano(), 10)}, "end": {strconv.FormatInt(now.UnixNano(), 10)}}
	var res struct {
		Data []map[string]string `json:"data"`
	}
	if _, err := c.Do(ctx, "GET", "/loki/api/v1/series?"+q.Encode(), nil, &res); err != nil {
		return nil, err
	}
	u, _ := url.Parse(c.Base)
	root := "loki://" + u.Host
	o := &provider.Observation{ObservedAt: now.UTC(), Coverage: map[string]any{"lookback": look.String()}}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "loki.instance", Name: u.Host, ProviderRef: root})
	type agg struct {
		streams int
		labels  map[string]bool
	}
	svcs := map[string]*agg{}
	for i, s := range res.Data {
		if i >= 5000 {
			o.NotRead("more than 5000 series; discovery truncated", provider.Scope{Type: "loki.service"})
			break
		}
		name := serviceOf(s)
		if name == "" {
			continue
		}
		a := svcs[name]
		if a == nil {
			a = &agg{labels: map[string]bool{}}
			svcs[name] = a
		}
		a.streams++
		for k := range s {
			a.labels[k] = true
		}
	}
	names := make([]string, 0, len(svcs))
	for n := range svcs {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		a := svcs[n]
		labels := make([]string, 0, len(a.labels))
		for k := range a.labels {
			labels = append(labels, k)
		}
		sort.Strings(labels)
		ref := root + "/service/" + n
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "loki.log_stream", Name: n, ProviderRef: ref,
			Attrs: map[string]any{"service": n, "labels": labels}, ObservedState: map[string]any{"streams": a.streams}})
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: root, DstRef: ref, Type: "contains", Method: provider.MethodObservedRuntime, Confidence: 1})
	}
	return o, nil
}

// Line is one log line returned by Query.
type Line struct {
	At     time.Time         `json:"at"`
	Labels map[string]string `json:"labels"`
	Text   string            `json:"text"`
}

// Query runs a LogQL log query over the window and returns at most limit (<=100) lines,
// newest first. It is used to attach log evidence to incidents and verifications.
func Query(ctx context.Context, cn provider.Connection, logql string, window time.Duration, limit int) ([]Line, error) {
	if window <= 0 || window > 24*time.Hour {
		return nil, provider.Business("window must be between 1s and 24h")
	}
	now := time.Now()
	return QueryRange(ctx, cn, logql, now.Add(-window), now, limit)
}

// QueryRange runs a LogQL log query between two times (at most 24 hours apart) and returns at
// most limit (<=100) lines, newest first.
func QueryRange(ctx context.Context, cn provider.Connection, logql string, start, end time.Time, limit int) ([]Line, error) {
	c, err := client(cn)
	if err != nil {
		return nil, err
	}
	if limit <= 0 || limit > 100 {
		limit = 100
	}
	if !end.After(start) || end.Sub(start) > 24*time.Hour {
		return nil, provider.Business("the range must be positive and at most 24 hours")
	}
	q := url.Values{"query": {logql}, "limit": {strconv.Itoa(limit)}, "direction": {"backward"},
		"start": {strconv.FormatInt(start.UnixNano(), 10)}, "end": {strconv.FormatInt(end.UnixNano(), 10)}}
	var res struct {
		Data struct {
			ResultType string `json:"resultType"`
			Result     []struct {
				Stream map[string]string `json:"stream"`
				Values [][2]string       `json:"values"`
			} `json:"result"`
		} `json:"data"`
	}
	if _, err := c.Do(ctx, "GET", "/loki/api/v1/query_range?"+q.Encode(), nil, &res); err != nil {
		return nil, err
	}
	if res.Data.ResultType != "streams" {
		return nil, provider.Business("query must return log lines, got %s", res.Data.ResultType)
	}
	var out []Line
	for _, s := range res.Data.Result {
		for _, v := range s.Values {
			ns, _ := strconv.ParseInt(v[0], 10, 64)
			out = append(out, Line{At: time.Unix(0, ns).UTC(), Labels: s.Stream, Text: v[1]})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].At.After(out[j].At) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// Plan refuses: the provider is read-only.
func (p *Provider) Plan(context.Context, provider.Connection, provider.ChangeRequest) (*provider.Plan, error) {
	return nil, provider.WithCode(provider.Business("the Loki provider is read-only"), provider.CodeInvalid)
}

// Apply refuses: the provider is read-only.
func (p *Provider) Apply(context.Context, provider.Connection, provider.ChangeRequest) (*provider.ApplyResult, error) {
	return nil, provider.WithCode(provider.Business("the Loki provider is read-only"), provider.CodeInvalid)
}

// Verify refuses: the provider is read-only.
func (p *Provider) Verify(context.Context, provider.Connection, provider.ChangeRequest) (*provider.VerifyResult, error) {
	return nil, provider.WithCode(provider.Business("the Loki provider is read-only"), provider.CodeInvalid)
}
