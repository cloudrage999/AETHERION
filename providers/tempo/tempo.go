// Package tempo is the first-party Grafana Tempo provider. It is read-only: it discovers the
// services that send traces and their span names through Tempo's tag search API, and looks
// up single traces for evidence.
package tempo

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/restclient"
)

// Name is the provider identifier.
const Name = "tempo"

// Provider implements provider.Provider for Tempo.
type Provider struct{}

// New returns a provider.
func New() *Provider { return &Provider{} }

var traceIDRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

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
		Name: Name, DisplayName: "Grafana Tempo", Category: "observability", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"Tempo 2.6"}, Discover: provider.SupportedWithLimits,
		Config: []provider.ParamSpec{{Name: "url", Type: "string", Required: true, Description: "Tempo HTTP API (port 3200)"}, {Name: "user", Type: "string"},
			{Name: "tenant", Type: "string", Description: "X-Scope-OrgID for multi-tenant Tempo"}, {Name: "lookback_hours", Type: "int", Default: 24},
			{Name: "allow_http", Type: "bool", Default: false}},
		SecretHint: "Optional password (with user) or bearer token, stored as a secret reference.",
		Limitations: []string{"Read-only.", "Services and span names come from tag search over the lookback window; recent data in the ingester is included.",
			"The service call graph needs Tempo's metrics-generator and a Prometheus; it is not read here.", "Bounded to 500 services and 200 span names each."},
		CatalogIDs: []string{"CAP-INT-036"},
	}
}

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := client(provider.Connection{Config: m})
	return err
}

// Health calls /api/echo then the tag search API.
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	c, err := client(cn)
	if err != nil {
		return err
	}
	code, err := c.Do(ctx, "GET", "/api/v2/search/tags", nil, nil)
	if err == nil && code == 404 {
		return provider.Permanent("not a Tempo 2.x API", nil)
	}
	return err
}

type tagValues struct {
	TagValues []struct {
		Value string `json:"value"`
	} `json:"tagValues"`
}

func (p *Provider) values(ctx context.Context, c *restclient.Client, tag, q string, look time.Duration) ([]string, error) {
	now := time.Now()
	v := url.Values{"start": {strconv.FormatInt(now.Add(-look).Unix(), 10)}, "end": {strconv.FormatInt(now.Unix(), 10)}}
	if q != "" {
		v.Set("q", q)
	}
	var tv tagValues
	if _, err := c.Do(ctx, "GET", "/api/v2/search/tag/"+tag+"/values?"+v.Encode(), nil, &tv); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(tv.TagValues))
	for _, x := range tv.TagValues {
		out = append(out, x.Value)
	}
	sort.Strings(out)
	return out, nil
}

// Discover lists services and their span names.
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	c, err := client(cn)
	if err != nil {
		return nil, err
	}
	look := time.Duration(provider.IntParam(cn.Config, "lookback_hours", 24)) * time.Hour
	svcs, err := p.values(ctx, c, "resource.service.name", "", look)
	if err != nil {
		return nil, err
	}
	u, _ := url.Parse(c.Base)
	root := "tempo://" + u.Host
	o := &provider.Observation{ObservedAt: time.Now().UTC(), Coverage: map[string]any{"lookback": look.String(), "not_read": []string{"service graph"}}}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "tempo.instance", Name: u.Host, ProviderRef: root})
	for i, s := range svcs {
		if i >= 500 {
			o.NotRead("more than 500 services; discovery truncated", provider.Scope{Type: "tempo.service"})
			break
		}
		names, err := p.values(ctx, c, "name", `{resource.service.name="`+s+`"}`, look)
		if err != nil {
			o.Warnings = append(o.Warnings, "span names of "+s+" not readable")
		}
		if len(names) > 200 {
			names = names[:200]
		}
		ref := root + "/service/" + s
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "tempo.service", Name: s, ProviderRef: ref, Attrs: map[string]any{"service": s, "operations": names}})
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: root, DstRef: ref, Type: "contains", Method: provider.MethodObservedRuntime, Confidence: 1})
	}
	return o, nil
}

// SpanSummary is one span of a trace looked up for evidence.
type SpanSummary struct {
	Service    string    `json:"service"`
	Name       string    `json:"name"`
	Error      bool      `json:"error"`
	SpanID     string    `json:"span_id,omitempty"`
	ParentID   string    `json:"parent_id,omitempty"`
	Start      time.Time `json:"start"`
	DurationMS float64   `json:"duration_ms"`
}

// Trace looks up one trace by id (32 hex characters) and summarises its spans.
func Trace(ctx context.Context, cn provider.Connection, id string) ([]SpanSummary, error) {
	if !traceIDRe.MatchString(id) {
		return nil, provider.Business("trace id must be 32 lowercase hex characters")
	}
	c, err := client(cn)
	if err != nil {
		return nil, err
	}
	var t struct {
		Batches []struct {
			Resource struct {
				Attributes []struct {
					Key   string `json:"key"`
					Value struct {
						StringValue string `json:"stringValue"`
					} `json:"value"`
				} `json:"attributes"`
			} `json:"resource"`
			ScopeSpans []struct {
				Spans []struct {
					Name         string `json:"name"`
					SpanID       string `json:"spanId"`
					ParentSpanID string `json:"parentSpanId"`
					Start        string `json:"startTimeUnixNano"`
					End          string `json:"endTimeUnixNano"`
					Status       struct {
						Code string `json:"code"`
					} `json:"status"`
				} `json:"spans"`
			} `json:"scopeSpans"`
		} `json:"batches"`
	}
	code, err := c.Do(ctx, "GET", "/api/traces/"+id, nil, &t)
	if err != nil {
		return nil, err
	}
	if code == 404 {
		return nil, provider.WithCode(provider.Business("trace %s not found", id), provider.CodeNotFound)
	}
	var out []SpanSummary
	for _, b := range t.Batches {
		svc := ""
		for _, a := range b.Resource.Attributes {
			if a.Key == "service.name" {
				svc = a.Value.StringValue
			}
		}
		for _, ss := range b.ScopeSpans {
			for _, s := range ss.Spans {
				st, _ := strconv.ParseInt(s.Start, 10, 64)
				en, _ := strconv.ParseInt(s.End, 10, 64)
				out = append(out, SpanSummary{Service: svc, Name: s.Name, Error: s.Status.Code == "STATUS_CODE_ERROR", SpanID: hexID(s.SpanID), ParentID: hexID(s.ParentSpanID),
					Start: time.Unix(0, st).UTC(), DurationMS: float64(en-st) / 1e6})
			}
		}
	}
	return out, nil
}

// hexID turns Tempo's base64 span ids into the usual hex form.
func hexID(b64 string) string {
	if b64 == "" {
		return ""
	}
	b, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return b64
	}
	return hex.EncodeToString(b)
}

func readOnly() error {
	return provider.WithCode(provider.Business("the Tempo provider is read-only"), provider.CodeInvalid)
}

// Plan refuses: the provider is read-only.
func (p *Provider) Plan(context.Context, provider.Connection, provider.ChangeRequest) (*provider.Plan, error) {
	return nil, readOnly()
}

// Apply refuses: the provider is read-only.
func (p *Provider) Apply(context.Context, provider.Connection, provider.ChangeRequest) (*provider.ApplyResult, error) {
	return nil, readOnly()
}

// Verify refuses: the provider is read-only.
func (p *Provider) Verify(context.Context, provider.Connection, provider.ChangeRequest) (*provider.VerifyResult, error) {
	return nil, readOnly()
}
