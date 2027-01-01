// Package pulsar is the first-party Apache Pulsar provider. Through the admin REST API it
// discovers clusters, tenants, namespaces (with retention), persistent topics with partitions,
// subscriptions and backlog, and creates namespaces and partitioned topics, sets namespace
// retention, and deletes topics only when no subscription has a backlog and nothing is connected.
package pulsar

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
const Name = "pulsar"

// Provider implements provider.Provider for Pulsar.
type Provider struct{}

// New returns a provider.
func New() *Provider { return &Provider{} }

var nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$`)

func client(cn provider.Connection) (*restclient.Client, error) {
	c, err := restclient.New(provider.StringParam(cn.Config, "url"), provider.BoolParam(cn.Config, "allow_http", false))
	if err != nil {
		return nil, err
	}
	if cn.Secret != "" {
		c.Bearer = cn.Secret
	}
	return c, nil
}

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	ns := []provider.ParamSpec{{Name: "tenant", Type: "string", Required: true}, {Name: "namespace", Type: "string", Required: true}}
	topic := append(append([]provider.ParamSpec{}, ns...), provider.ParamSpec{Name: "topic", Type: "string", Required: true})
	return provider.Capabilities{
		Name: Name, DisplayName: "Apache Pulsar", Category: "messaging", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"Apache Pulsar 4.0 (standalone)"}, Discover: provider.Supported,
		Config:     []provider.ParamSpec{{Name: "url", Type: "string", Required: true, Description: "Admin (web service) URL"}, {Name: "allow_http", Type: "bool", Default: false}},
		SecretHint: "Optional JWT for token authentication.",
		Operations: []provider.OperationSpec{
			{Name: "pulsar.create_namespace", Title: "Create namespace", Support: provider.Supported, BaseRisk: "low", Idempotent: true, PlanExact: true,
				Description: "Creates a namespace in an existing tenant.", Rollback: "delete the namespace once it is empty", Params: ns},
			{Name: "pulsar.create_topic", Title: "Create partitioned topic", Support: provider.Supported, BaseRisk: "low", Idempotent: true, PlanExact: true,
				Description: "Creates a persistent partitioned topic. An existing topic with the same partition count is a noop; a different count is refused.",
				Rollback:    "pulsar.delete_topic",
				Undo:        provider.UndoBy("pulsar.delete_topic", "tenant", "namespace", "topic"), Params: append(topic, provider.ParamSpec{Name: "partitions", Type: "int", Required: true})},
			{Name: "pulsar.set_retention", Title: "Set namespace retention", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "Sets how long and how much acknowledged data a namespace keeps (-1 is unlimited). The plan shows the current policy.",
				Rollback:    "set the previous values shown in the plan",
				Undo:        provider.UndoBy("pulsar.set_retention", "tenant", "namespace", "minutes=$fact:current.retentionTimeInMinutes", "size_mb=$fact:current.retentionSizeInMB"),
				Params:      append(ns, provider.ParamSpec{Name: "minutes", Type: "int", Required: true}, provider.ParamSpec{Name: "size_mb", Type: "int", Required: true})},
			{Name: "pulsar.delete_topic", Title: "Delete topic", Support: provider.Supported, BaseRisk: "high", Destructive: true, PlanExact: true,
				Description: "Deletes a persistent partitioned topic. Refused while any subscription has a backlog or producers or consumers are connected.",
				Rollback:    "none: messages are deleted", Params: topic},
		},
		Limitations: []string{"Persistent partitioned topics only; non-partitioned topics are discovered but not managed.", "Tenants, clusters and geo-replication are read-only.",
			"Schemas, functions and connectors are not managed."},
		CatalogIDs: []string{"CAP-INT-058"},
	}
}

// ValidateConfig checks configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := client(provider.Connection{Config: m})
	return err
}

// Health lists clusters.
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	c, err := client(cn)
	if err != nil {
		return err
	}
	var cl []string
	code, err := c.Do(ctx, "GET", "/admin/v2/clusters", nil, &cl)
	if err == nil && (code == 404 || len(cl) == 0) {
		return provider.Permanent("not a Pulsar admin API", nil)
	}
	return err
}

type subStats struct {
	MsgBacklog int64 `json:"msgBacklog"`
	Consumers  []any `json:"consumers"`
	Type       string
}

type topicStats struct {
	MsgRateIn     float64             `json:"msgRateIn"`
	MsgRateOut    float64             `json:"msgRateOut"`
	StorageSize   int64               `json:"storageSize"`
	Publishers    []any               `json:"publishers"`
	Subscriptions map[string]subStats `json:"subscriptions"`
}

type retention struct {
	Minutes int `json:"retentionTimeInMinutes"`
	SizeMB  int `json:"retentionSizeInMB"`
}

func esc(parts ...string) string {
	out := make([]string, len(parts))
	for i, p := range parts {
		out[i] = url.PathEscape(p)
	}
	return strings.Join(out, "/")
}

// Discover walks clusters, tenants, namespaces and partitioned topics.
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	c, err := client(cn)
	if err != nil {
		return nil, err
	}
	var clusters, tenants []string
	if _, err := c.Do(ctx, "GET", "/admin/v2/clusters", nil, &clusters); err != nil {
		return nil, err
	}
	if _, err := c.Do(ctx, "GET", "/admin/v2/tenants", nil, &tenants); err != nil {
		return nil, err
	}
	u, _ := url.Parse(c.Base)
	root := "pulsar://" + u.Host
	o := &provider.Observation{ObservedAt: time.Now().UTC()}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "pulsar.instance", Name: u.Host, ProviderRef: root, Attrs: map[string]any{"clusters": clusters}})
	rel := func(src, dst, typ string) {
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: src, DstRef: dst, Type: typ, Method: provider.MethodObservedConfig, Confidence: 1})
	}
	sort.Strings(tenants)
	for _, t := range tenants {
		tref := root + "/" + t
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "pulsar.tenant", Name: t, ProviderRef: tref})
		rel(root, tref, "contains")
		var nss []string
		if _, err := c.Do(ctx, "GET", "/admin/v2/namespaces/"+esc(t), nil, &nss); err != nil {
			return nil, err
		}
		for _, ns := range nss {
			nref := root + "/" + ns
			var ret retention
			_, _ = c.Do(ctx, "GET", "/admin/v2/namespaces/"+ns+"/retention", nil, &ret)
			o.Entities = append(o.Entities, provider.EntityObservation{Type: "pulsar.namespace", Name: ns, ProviderRef: nref,
				Attrs: map[string]any{"retention_minutes": ret.Minutes, "retention_size_mb": ret.SizeMB}})
			rel(tref, nref, "contains")
			if t == "pulsar" { // system tenant: namespaces only
				continue
			}
			var topics []string
			if _, err := c.Do(ctx, "GET", "/admin/v2/persistent/"+ns+"/partitioned", nil, &topics); err != nil {
				return nil, err
			}
			for _, full := range topics {
				short := full[strings.LastIndex(full, "/")+1:]
				var meta struct {
					Partitions int `json:"partitions"`
				}
				_, _ = c.Do(ctx, "GET", "/admin/v2/persistent/"+ns+"/"+url.PathEscape(short)+"/partitions", nil, &meta)
				var st topicStats
				_, _ = c.Do(ctx, "GET", "/admin/v2/persistent/"+ns+"/"+url.PathEscape(short)+"/partitioned-stats", nil, &st)
				ref := root + "/" + ns + "/" + short
				backlog := int64(0)
				for _, s := range st.Subscriptions {
					backlog += s.MsgBacklog
				}
				o.Entities = append(o.Entities, provider.EntityObservation{Type: "pulsar.topic", Name: full, ProviderRef: ref,
					Attrs: map[string]any{"partitions": meta.Partitions},
					ObservedState: map[string]any{"subscriptions": len(st.Subscriptions), "backlog": backlog, "producers": len(st.Publishers),
						"storage_bytes": st.StorageSize, "rate_in": st.MsgRateIn, "rate_out": st.MsgRateOut}})
				rel(nref, ref, "contains")
				for name, s := range st.Subscriptions {
					sref := ref + "/subscription/" + name
					o.Entities = append(o.Entities, provider.EntityObservation{Type: "pulsar.subscription", Name: short + "/" + name, ProviderRef: sref,
						ObservedState: map[string]any{"backlog": s.MsgBacklog, "consumers": len(s.Consumers)}})
					rel(ref, sref, "contains")
				}
			}
		}
	}
	return o, nil
}

type target struct{ tenant, ns, topic string }

func parse(params map[string]any, needTopic bool) (target, error) {
	t := target{provider.StringParam(params, "tenant"), provider.StringParam(params, "namespace"), provider.StringParam(params, "topic")}
	for _, v := range []string{t.tenant, t.ns} {
		if !nameRe.MatchString(v) {
			return t, provider.Business("tenant and namespace must be simple names")
		}
	}
	if needTopic && !nameRe.MatchString(t.topic) {
		return t, provider.Business("topic must be a simple name")
	}
	if t.tenant == "pulsar" {
		return t, provider.Business("the system tenant is read-only")
	}
	return t, nil
}

func (t target) nsPath() string    { return "/admin/v2/namespaces/" + esc(t.tenant, t.ns) }
func (t target) topicPath() string { return "/admin/v2/persistent/" + esc(t.tenant, t.ns, t.topic) }
func (t target) ref() string {
	if t.topic == "" {
		return "pulsar:" + t.tenant + "/" + t.ns
	}
	return "pulsar:persistent://" + t.tenant + "/" + t.ns + "/" + t.topic
}

func nsExists(ctx context.Context, c *restclient.Client, t target) (bool, error) {
	var nss []string
	code, err := c.Do(ctx, "GET", "/admin/v2/namespaces/"+esc(t.tenant), nil, &nss)
	if err != nil {
		return false, err
	}
	if code == 404 {
		return false, provider.WithCode(provider.Business("tenant %q does not exist", t.tenant), provider.CodeNotFound)
	}
	for _, n := range nss {
		if n == t.tenant+"/"+t.ns {
			return true, nil
		}
	}
	return false, nil
}

// partitions returns the topic's partition count, or -1 when it does not exist.
func partitions(ctx context.Context, c *restclient.Client, t target) (int, error) {
	var topics []string
	if _, err := c.Do(ctx, "GET", "/admin/v2/persistent/"+esc(t.tenant, t.ns)+"/partitioned", nil, &topics); err != nil {
		return 0, err
	}
	want := "persistent://" + t.tenant + "/" + t.ns + "/" + t.topic
	for _, x := range topics {
		if x == want {
			var meta struct {
				Partitions int `json:"partitions"`
			}
			if _, err := c.Do(ctx, "GET", t.topicPath()+"/partitions", nil, &meta); err != nil {
				return 0, err
			}
			return meta.Partitions, nil
		}
	}
	return -1, nil
}

// blockers lists why a topic cannot be deleted safely.
func blockers(ctx context.Context, c *restclient.Client, t target) ([]string, error) {
	var st topicStats
	if _, err := c.Do(ctx, "GET", t.topicPath()+"/partitioned-stats", nil, &st); err != nil {
		return nil, err
	}
	var out []string
	if len(st.Publishers) > 0 {
		out = append(out, fmt.Sprintf("%d producer(s) connected", len(st.Publishers)))
	}
	names := make([]string, 0, len(st.Subscriptions))
	for n := range st.Subscriptions {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		s := st.Subscriptions[n]
		if s.MsgBacklog > 0 {
			out = append(out, fmt.Sprintf("subscription %s has %d unacknowledged message(s)", n, s.MsgBacklog))
		}
		if len(s.Consumers) > 0 {
			out = append(out, fmt.Sprintf("subscription %s has %d consumer(s) connected", n, len(s.Consumers)))
		}
	}
	return out, nil
}

func noop(ref, typ string) *provider.Plan {
	return &provider.Plan{Exact: true, Noop: true, TargetRef: ref, Changes: []provider.PlannedChange{{Action: "noop", Type: typ, ProviderRef: ref}}}
}

func retentionParams(params map[string]any) (retention, error) {
	r := retention{Minutes: provider.IntParam(params, "minutes", -2), SizeMB: provider.IntParam(params, "size_mb", -2)}
	if r.Minutes < -1 || r.SizeMB < -1 || r.Minutes > 5256000 || r.SizeMB > 100000000 {
		return r, provider.Business("minutes and size_mb must be -1 (unlimited) or between 0 and their limits")
	}
	return r, nil
}

// Plan states the change against current state.
func (p *Provider) Plan(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	c, err := client(cn)
	if err != nil {
		return nil, err
	}
	switch r.Operation {
	case "pulsar.create_namespace":
		t, err := parse(r.Params, false)
		if err != nil {
			return nil, err
		}
		ok, err := nsExists(ctx, c, t)
		if err != nil {
			return nil, err
		}
		if ok {
			return noop(t.ref(), "pulsar.namespace"), nil
		}
		return &provider.Plan{Exact: true, TargetRef: t.ref(), Changes: []provider.PlannedChange{{Action: "create", Type: "pulsar.namespace", ProviderRef: t.ref()}}}, nil
	case "pulsar.create_topic":
		t, err := parse(r.Params, true)
		if err != nil {
			return nil, err
		}
		n := provider.IntParam(r.Params, "partitions", 0)
		if n < 1 || n > 1024 {
			return nil, provider.Business("partitions must be between 1 and 1024")
		}
		if ok, err := nsExists(ctx, c, t); err != nil {
			return nil, err
		} else if !ok {
			return nil, provider.WithCode(provider.Business("namespace %s/%s does not exist", t.tenant, t.ns), provider.CodeNotFound)
		}
		cur, err := partitions(ctx, c, t)
		if err != nil {
			return nil, err
		}
		switch {
		case cur == n:
			return noop(t.ref(), "pulsar.topic"), nil
		case cur >= 0:
			return nil, provider.WithCode(provider.Business("topic exists with %d partitions (asked for %d)", cur, n), provider.CodeConflict)
		}
		return &provider.Plan{Exact: true, TargetRef: t.ref(), Facts: map[string]any{"partitions": n},
			Changes: []provider.PlannedChange{{Action: "create", Type: "pulsar.topic", ProviderRef: t.ref(), Detail: fmt.Sprintf("%d partitions", n)}}}, nil
	case "pulsar.set_retention":
		t, err := parse(r.Params, false)
		if err != nil {
			return nil, err
		}
		want, err := retentionParams(r.Params)
		if err != nil {
			return nil, err
		}
		var cur retention
		code, err := c.Do(ctx, "GET", t.nsPath()+"/retention", nil, &cur)
		if err != nil {
			return nil, err
		}
		if code == 404 {
			return nil, provider.WithCode(provider.Business("namespace %s/%s does not exist", t.tenant, t.ns), provider.CodeNotFound)
		}
		if cur == want {
			return noop(t.ref(), "pulsar.namespace"), nil
		}
		pl := &provider.Plan{Exact: true, TargetRef: t.ref(), Facts: map[string]any{"current": cur, "desired": want},
			Changes: []provider.PlannedChange{{Action: "update", Type: "pulsar.namespace", ProviderRef: t.ref(),
				Detail: fmt.Sprintf("retention %d min / %d MB -> %d min / %d MB", cur.Minutes, cur.SizeMB, want.Minutes, want.SizeMB)}}}
		if (want.Minutes >= 0 && (cur.Minutes < 0 || want.Minutes < cur.Minutes)) || (want.SizeMB >= 0 && (cur.SizeMB < 0 || want.SizeMB < cur.SizeMB)) {
			pl.Warnings = append(pl.Warnings, "retention shrinks: acknowledged data older or larger than the new limits will be deleted")
		}
		return pl, nil
	case "pulsar.delete_topic":
		t, err := parse(r.Params, true)
		if err != nil {
			return nil, err
		}
		cur, err := partitions(ctx, c, t)
		if err != nil {
			return nil, err
		}
		if cur < 0 {
			return noop(t.ref(), "pulsar.topic"), nil
		}
		b, err := blockers(ctx, c, t)
		if err != nil {
			return nil, err
		}
		if len(b) > 0 {
			return nil, provider.WithCode(provider.Business("topic is in use: %s", strings.Join(b, "; ")), provider.CodeConflict)
		}
		return &provider.Plan{Exact: true, TargetRef: t.ref(), Facts: map[string]any{"partitions": cur},
			Changes: []provider.PlannedChange{{Action: "delete", Type: "pulsar.topic", ProviderRef: t.ref()}}}, nil
	}
	return nil, provider.Business("unknown operation %q", r.Operation)
}

// Apply performs the change, re-checking the preconditions.
func (p *Provider) Apply(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	pl, err := p.Plan(ctx, cn, r)
	if err != nil {
		return nil, err
	}
	if pl.Noop {
		return &provider.ApplyResult{Applied: false, Output: []string{"already in the desired state"}}, nil
	}
	c, _ := client(cn)
	t, _ := parse(r.Params, r.Operation == "pulsar.create_topic" || r.Operation == "pulsar.delete_topic")
	switch r.Operation {
	case "pulsar.create_namespace":
		_, err = c.Do(ctx, "PUT", t.nsPath(), []byte{}, nil)
	case "pulsar.create_topic":
		_, err = c.Do(ctx, "PUT", t.topicPath()+"/partitions", provider.IntParam(r.Params, "partitions", 0), nil)
	case "pulsar.set_retention":
		want, _ := retentionParams(r.Params)
		_, err = c.Do(ctx, "POST", t.nsPath()+"/retention", want, nil)
	case "pulsar.delete_topic":
		_, err = c.Do(ctx, "DELETE", t.topicPath()+"/partitions", nil, nil)
	}
	if err != nil {
		return nil, err
	}
	return &provider.ApplyResult{Applied: true, Output: []string{pl.Changes[0].Action + " " + t.ref()}}, nil
}

// Verify reads state back.
func (p *Provider) Verify(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	c, err := client(cn)
	if err != nil {
		return nil, err
	}
	t, err := parse(r.Params, r.Operation == "pulsar.create_topic" || r.Operation == "pulsar.delete_topic")
	if err != nil {
		return nil, err
	}
	var check provider.Check
	switch r.Operation {
	case "pulsar.create_namespace":
		ok, err := nsExists(ctx, c, t)
		if err != nil {
			return nil, err
		}
		check = provider.Check{Name: "namespace exists", Passed: ok}
	case "pulsar.create_topic":
		n, err := partitions(ctx, c, t)
		if err != nil {
			return nil, err
		}
		want := provider.IntParam(r.Params, "partitions", 0)
		check = provider.Check{Name: "topic exists with the requested partitions", Passed: n == want, Detail: fmt.Sprintf("%d partitions", n)}
	case "pulsar.set_retention":
		want, _ := retentionParams(r.Params)
		var cur retention
		if _, err := c.Do(ctx, "GET", t.nsPath()+"/retention", nil, &cur); err != nil {
			return nil, err
		}
		check = provider.Check{Name: "retention matches", Passed: cur == want, Detail: fmt.Sprintf("%d min / %d MB", cur.Minutes, cur.SizeMB)}
	case "pulsar.delete_topic":
		n, err := partitions(ctx, c, t)
		if err != nil {
			return nil, err
		}
		check = provider.Check{Name: "topic is gone", Passed: n < 0}
	default:
		return nil, provider.Business("unknown operation %q", r.Operation)
	}
	out := provider.Verified
	if !check.Passed {
		out = provider.VerifyFailed
	}
	return &provider.VerifyResult{Outcome: out, Checks: []provider.Check{check}}, nil
}
