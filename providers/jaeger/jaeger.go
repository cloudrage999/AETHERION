// Package jaeger is the first-party Jaeger provider. It is read-only: it discovers traced
// services, their operations, and the service-to-service call graph Jaeger derives from
// traces, which become runtime-observed "calls" relationships in the inventory graph.
package jaeger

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
const Name = "jaeger"

// Provider implements provider.Provider for Jaeger.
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
		Name: Name, DisplayName: "Jaeger", Category: "observability", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"Jaeger 1.62 (query API)"}, Discover: provider.SupportedWithLimits,
		Config: []provider.ParamSpec{{Name: "url", Type: "string", Required: true, Description: "Jaeger query base URL (port 16686)"}, {Name: "user", Type: "string"},
			{Name: "lookback_hours", Type: "int", Default: 24}, {Name: "allow_http", Type: "bool", Default: false}},
		SecretHint: "Optional password (with user) or bearer token of a fronting proxy, stored as a secret reference.",
		Limitations: []string{"Read-only.", "Uses the Jaeger query HTTP API (/api/...), which Jaeger documents as internal; tested with 1.62.",
			"The call graph covers the lookback window only; with production storage it needs the spark dependencies job.", "Bounded to 500 services and 200 operations each."},
		CatalogIDs: []string{"CAP-INT-037"},
	}
}

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := client(provider.Connection{Config: m})
	return err
}

// Health lists services.
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	c, err := client(cn)
	if err != nil {
		return err
	}
	code, err := c.Do(ctx, "GET", "/api/services", nil, nil)
	if err == nil && code == 404 {
		return provider.Permanent("not a Jaeger query API", nil)
	}
	return err
}

// Discover reads services, operations and dependencies.
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	c, err := client(cn)
	if err != nil {
		return nil, err
	}
	var svcs struct {
		Data []string `json:"data"`
	}
	if _, err := c.Do(ctx, "GET", "/api/services", nil, &svcs); err != nil {
		return nil, err
	}
	u, _ := url.Parse(c.Base)
	root := "jaeger://" + u.Host
	look := time.Duration(provider.IntParam(cn.Config, "lookback_hours", 24)) * time.Hour
	o := &provider.Observation{ObservedAt: time.Now().UTC(), Coverage: map[string]any{"lookback": look.String()}}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "jaeger.instance", Name: u.Host, ProviderRef: root})
	sort.Strings(svcs.Data)
	for i, s := range svcs.Data {
		if i >= 500 {
			o.NotRead("more than 500 services; discovery truncated", provider.Scope{Type: "jaeger.service"})
			break
		}
		var ops struct {
			Data []struct {
				Name     string `json:"name"`
				SpanKind string `json:"spanKind"`
			} `json:"data"`
		}
		_, _ = c.Do(ctx, "GET", "/api/operations?service="+url.QueryEscape(s), nil, &ops)
		names := []string{}
		for j, op := range ops.Data {
			if j < 200 {
				names = append(names, op.Name)
			}
		}
		sort.Strings(names)
		ref := root + "/service/" + s
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "jaeger.service", Name: s, ProviderRef: ref,
			Attrs: map[string]any{"service": s, "operations": names}})
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: root, DstRef: ref, Type: "contains", Method: provider.MethodObservedRuntime, Confidence: 1})
	}
	var deps struct {
		Data []struct {
			Parent    string `json:"parent"`
			Child     string `json:"child"`
			CallCount int64  `json:"callCount"`
		} `json:"data"`
	}
	end := time.Now().UnixMilli()
	if _, err := c.Do(ctx, "GET", "/api/dependencies?endTs="+strconv.FormatInt(end, 10)+"&lookback="+strconv.FormatInt(look.Milliseconds(), 10), nil, &deps); err != nil {
		o.NotRead("dependencies not readable", provider.Scope{Relationship: "calls"})
	}
	for _, d := range deps.Data {
		if d.Parent == d.Child {
			continue
		}
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: root + "/service/" + d.Parent, DstRef: root + "/service/" + d.Child,
			Type: "calls", Method: provider.MethodObservedRuntime, Confidence: 1})
		for i := range o.Entities {
			if o.Entities[i].Type == "jaeger.service" && o.Entities[i].Name == d.Parent {
				calls, _ := o.Entities[i].Attrs["calls"].(map[string]any)
				if calls == nil {
					calls = map[string]any{}
					o.Entities[i].Attrs["calls"] = calls
				}
				calls[d.Child] = d.CallCount
			}
		}
	}
	return o, nil
}

func readOnly() error {
	return provider.WithCode(provider.Business("the Jaeger provider is read-only"), provider.CodeInvalid)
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
