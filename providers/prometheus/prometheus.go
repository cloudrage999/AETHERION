// Package prometheus is the first-party Prometheus provider. It is read-only: it discovers
// scrape targets (job, health, last error), rule groups and firing alerts, and runs bounded
// PromQL queries and exemplar lookups that link metrics to traces (CAP-OBS-002).
package prometheus

import (
	"context"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/restclient"
)

// Name is the provider identifier.
const Name = "prometheus"

// Provider implements provider.Provider for Prometheus.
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
	return c, nil
}

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	return provider.Capabilities{
		Name: Name, DisplayName: "Prometheus", Category: "observability", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"Prometheus 3.0"}, Discover: provider.Supported,
		Config:     []provider.ParamSpec{{Name: "url", Type: "string", Required: true}, {Name: "user", Type: "string"}, {Name: "allow_http", Type: "bool", Default: false}},
		SecretHint: "Optional password (with user) or bearer token, stored as a secret reference.",
		Limitations: []string{"Read-only: rules, targets and retention are not managed.", "Queries are bounded: at most 24 hours, 11,000 points per series and 50 series.",
			"Exemplars exist only when Prometheus runs with exemplar storage and targets expose them (OpenMetrics)."},
		CatalogIDs: []string{"CAP-INT-033", "CAP-OBS-002"},
	}
}

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := client(provider.Connection{Config: m})
	return err
}

type envelope[T any] struct {
	Status string `json:"status"`
	Data   T      `json:"data"`
	Error  string `json:"error"`
}

func get[T any](ctx context.Context, cn provider.Connection, path string, q url.Values) (T, error) {
	var out envelope[T]
	c, err := client(cn)
	if err != nil {
		return out.Data, err
	}
	if q != nil {
		path += "?" + q.Encode()
	}
	code, err := c.Do(ctx, "GET", path, nil, &out)
	if err != nil {
		return out.Data, err
	}
	if code == 404 {
		return out.Data, provider.Permanent("not a Prometheus API", nil)
	}
	if out.Status != "success" {
		return out.Data, provider.Business("Prometheus: %s", out.Error)
	}
	return out.Data, nil
}

// Health reads the build information.
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	_, err := get[map[string]any](ctx, cn, "/api/v1/status/buildinfo", nil)
	return err
}

type target struct {
	Labels     map[string]string `json:"labels"`
	ScrapeURL  string            `json:"scrapeUrl"`
	Health     string            `json:"health"`
	LastError  string            `json:"lastError"`
	LastScrape time.Time         `json:"lastScrape"`
}

// Discover lists scrape targets, rule groups and firing alerts.
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	bi, err := get[map[string]any](ctx, cn, "/api/v1/status/buildinfo", nil)
	if err != nil {
		return nil, err
	}
	ts, err := get[struct {
		Active []target `json:"activeTargets"`
	}](ctx, cn, "/api/v1/targets", url.Values{"state": {"active"}})
	if err != nil {
		return nil, err
	}
	rules, err := get[struct {
		Groups []struct {
			Name  string `json:"name"`
			File  string `json:"file"`
			Rules []struct {
				Name  string `json:"name"`
				Type  string `json:"type"`
				State string `json:"state"`
			} `json:"rules"`
		} `json:"groups"`
	}](ctx, cn, "/api/v1/rules", nil)
	if err != nil {
		return nil, err
	}
	u := provider.StringParam(cn.Config, "url")
	root := "prometheus://" + u
	o := &provider.Observation{ObservedAt: time.Now().UTC(), Coverage: map[string]any{"inspected": []string{"targets", "rule groups", "alert states"},
		"not_inspected": []string{"series and samples (queried on demand)", "TSDB status"}}}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "prometheus.server", Name: u, ProviderRef: root, Attrs: map[string]any{"version": bi["version"]}})
	rel := func(src, dst string) {
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: src, DstRef: dst, Type: "contains", Method: provider.MethodObservedRuntime, Confidence: 1})
	}
	jobs := map[string][]target{}
	for _, t := range ts.Active {
		jobs[t.Labels["job"]] = append(jobs[t.Labels["job"]], t)
	}
	names := make([]string, 0, len(jobs))
	for j := range jobs {
		names = append(names, j)
	}
	sort.Strings(names)
	for _, j := range names {
		jref := root + "/job/" + j
		up := 0
		for _, t := range jobs[j] {
			if t.Health == "up" {
				up++
			}
		}
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "prometheus.job", Name: j, ProviderRef: jref, ObservedState: map[string]any{"targets": len(jobs[j]), "up": up}})
		rel(root, jref)
		for _, t := range jobs[j] {
			tref := jref + "/" + t.Labels["instance"]
			o.Entities = append(o.Entities, provider.EntityObservation{Type: "prometheus.target", Name: t.Labels["instance"], ProviderRef: tref, Attrs: map[string]any{"scrape_url": t.ScrapeURL},
				ObservedState: map[string]any{"health": t.Health, "last_error": t.LastError, "last_scrape": t.LastScrape}})
			rel(jref, tref)
		}
	}
	for _, g := range rules.Groups {
		gref := root + "/rules/" + g.Name
		firing := 0
		for _, r := range g.Rules {
			if r.State == "firing" {
				firing++
			}
		}
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "prometheus.rule_group", Name: g.Name, ProviderRef: gref, Attrs: map[string]any{"file": g.File},
			ObservedState: map[string]any{"rules": len(g.Rules), "firing": firing}})
		rel(root, gref)
	}
	return o, nil
}

// Series is one result series.
type Series struct {
	Labels map[string]string `json:"labels"`
	Points [][2]float64      `json:"points"` // unix seconds, value
}

// QueryRange runs a bounded PromQL range query.
func QueryRange(ctx context.Context, cn provider.Connection, promql string, start, end time.Time, step time.Duration) ([]Series, error) {
	if promql == "" || len(promql) > 2000 {
		return nil, provider.Business("query is required (at most 2000 characters)")
	}
	if !end.After(start) || end.Sub(start) > 24*time.Hour {
		return nil, provider.Business("the range must be positive and at most 24 hours")
	}
	if step < time.Second {
		step = time.Second
	}
	if end.Sub(start)/step > 11000 {
		step = end.Sub(start) / 11000
	}
	res, err := get[struct {
		ResultType string `json:"resultType"`
		Result     []struct {
			Metric map[string]string `json:"metric"`
			Values [][2]any          `json:"values"`
		} `json:"result"`
	}](ctx, cn, "/api/v1/query_range", url.Values{"query": {promql}, "start": {ts(start)}, "end": {ts(end)}, "step": {strconv.FormatFloat(step.Seconds(), 'f', -1, 64)}})
	if err != nil {
		return nil, err
	}
	var out []Series
	for i, r := range res.Result {
		if i == 50 {
			break
		}
		s := Series{Labels: r.Metric}
		for _, v := range r.Values {
			t, _ := v[0].(float64)
			f, _ := strconv.ParseFloat(fmt.Sprint(v[1]), 64)
			s.Points = append(s.Points, [2]float64{t, f})
		}
		out = append(out, s)
	}
	return out, nil
}

func ts(t time.Time) string { return strconv.FormatFloat(float64(t.UnixNano())/1e9, 'f', 3, 64) }

// Exemplar links a metric sample to a trace.
type Exemplar struct {
	Series  map[string]string `json:"series"`
	TraceID string            `json:"trace_id"`
	Value   float64           `json:"value"`
	At      time.Time         `json:"at"`
}

// Exemplars returns the exemplars recorded for a selector in a range, highest value first.
func Exemplars(ctx context.Context, cn provider.Connection, promql string, start, end time.Time) ([]Exemplar, error) {
	if promql == "" || len(promql) > 2000 {
		return nil, provider.Business("query is required (at most 2000 characters)")
	}
	res, err := get[[]struct {
		SeriesLabels map[string]string `json:"seriesLabels"`
		Exemplars    []struct {
			Labels    map[string]string `json:"labels"`
			Value     string            `json:"value"`
			Timestamp float64           `json:"timestamp"`
		} `json:"exemplars"`
	}](ctx, cn, "/api/v1/query_exemplars", url.Values{"query": {promql}, "start": {ts(start)}, "end": {ts(end)}})
	if err != nil {
		return nil, err
	}
	var out []Exemplar
	for _, s := range res {
		for _, e := range s.Exemplars {
			id := e.Labels["trace_id"]
			if id == "" {
				id = e.Labels["traceID"]
			}
			if id == "" {
				continue
			}
			v, _ := strconv.ParseFloat(e.Value, 64)
			out = append(out, Exemplar{Series: s.SeriesLabels, TraceID: id, Value: v, At: time.Unix(0, int64(e.Timestamp*1e9)).UTC()})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Value > out[j].Value })
	return out, nil
}

func readOnly() error {
	return provider.WithCode(provider.Business("the Prometheus provider is read-only"), provider.CodeInvalid)
}

// Plan refuses: read-only.
func (p *Provider) Plan(context.Context, provider.Connection, provider.ChangeRequest) (*provider.Plan, error) {
	return nil, readOnly()
}

// Apply refuses: read-only.
func (p *Provider) Apply(context.Context, provider.Connection, provider.ChangeRequest) (*provider.ApplyResult, error) {
	return nil, readOnly()
}

// Verify refuses: read-only.
func (p *Provider) Verify(context.Context, provider.Connection, provider.ChangeRequest) (*provider.VerifyResult, error) {
	return nil, readOnly()
}
