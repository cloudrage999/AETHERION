// Package rabbitmq is the first-party RabbitMQ provider. It uses the management HTTP API to
// discover the cluster, nodes, virtual hosts, queues (with depth and consumers), exchanges
// and bindings, and to declare and delete queues with verification.
package rabbitmq

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/aetherion/aetherion/pkg/provider/netguard"

	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
)

// Name is the provider identifier.
const Name = "rabbitmq"

// Provider implements provider.Provider for RabbitMQ.
type Provider struct{}

// New returns a provider.
func New() *Provider { return &Provider{} }

var nameRe = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,200}$`)

type client struct {
	base, user, pass string
	http             *http.Client
}

func newClient(cn provider.Connection) (*client, error) {
	u := strings.TrimRight(provider.StringParam(cn.Config, "url"), "/")
	user := provider.StringParam(cn.Config, "user")
	pu, err := url.Parse(u)
	if err != nil || (pu.Scheme != "http" && pu.Scheme != "https") || pu.Host == "" || pu.User != nil {
		return nil, provider.Permanent("url must be the management API base URL (http(s)://host:15672)", err)
	}
	if user == "" {
		return nil, provider.Permanent("user is required", nil)
	}
	return &client{base: u, user: user, pass: cn.Secret, http: &http.Client{CheckRedirect: netguard.SameHostRedirect, Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: nil, DialContext: netguard.DialContext}}}, nil
}

func (c *client) do(ctx context.Context, method, path string, body any, out any) (int, error) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+"/api"+path, rd)
	if err != nil {
		return 0, err
	}
	req.SetBasicAuth(c.user, c.pass)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, provider.WithCode(provider.Transient("management API unreachable", err), provider.CodeUnavailable)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	switch {
	case resp.StatusCode == 401 || resp.StatusCode == 403:
		return resp.StatusCode, provider.WithCode(provider.Permanent("not authorized", nil), provider.CodeAuth)
	case resp.StatusCode == 404:
		return 404, nil
	case resp.StatusCode >= 400:
		var e struct {
			Reason string `json:"reason"`
		}
		_ = json.Unmarshal(b, &e)
		return resp.StatusCode, provider.Business("management API %d: %s", resp.StatusCode, e.Reason)
	}
	if out != nil && len(b) > 0 {
		if err := json.Unmarshal(b, out); err != nil {
			return resp.StatusCode, provider.Transient("unreadable response", err)
		}
	}
	return resp.StatusCode, nil
}

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	q := []provider.ParamSpec{{Name: "vhost", Type: "string", Default: "/"}, {Name: "queue", Type: "string", Required: true}}
	return provider.Capabilities{
		Name: Name, DisplayName: "RabbitMQ", Category: "messaging", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"RabbitMQ 3.13"}, Discover: provider.Supported,
		Config: []provider.ParamSpec{{Name: "url", Type: "string", Required: true, Description: "Management API, http(s)://host:15672"}, {Name: "user", Type: "string", Required: true},
			{Name: "amqp_url", Type: "string", Description: "AMQP endpoint for redrive, amqp(s)://host:port; defaults to amqp on the management host, port 5672"}},
		SecretHint: "The management user's password, stored as a secret reference.",
		Operations: []provider.OperationSpec{
			{Name: "rabbitmq.declare_queue", Title: "Declare queue", Support: provider.Supported, BaseRisk: "low", Idempotent: true, PlanExact: true,
				Description: "Declares a durable classic or quorum queue, optionally with a length limit and dead-letter exchange.",
				Rollback:    "rabbitmq.delete_queue while it is empty",
				Undo:        provider.UndoBy("rabbitmq.delete_queue", "vhost=$?param:vhost", "queue"),
				Params: append(q, provider.ParamSpec{Name: "type", Type: "string", Default: "quorum", Enum: []string{"classic", "quorum"}},
					provider.ParamSpec{Name: "max_length", Type: "int", Description: "x-max-length"},
					provider.ParamSpec{Name: "dead_letter_exchange", Type: "string"}),
				Limitations: []string{"arguments of an existing queue cannot change; a different declaration is refused"}},
			{Name: "rabbitmq.delete_queue", Title: "Delete queue", Support: provider.Supported, BaseRisk: "high", Destructive: true, Idempotent: true, PlanExact: true,
				Description: "Deletes a queue; refused while it holds messages or has consumers unless force is set. The plan uses queue statistics (which lag by seconds); the delete itself carries the server-side if-empty and if-unused guards.", Rollback: "none: messages are gone",
				Params: append(q, provider.ParamSpec{Name: "force", Type: "bool", Default: false})},
			redriveSpec(),
		},
		Limitations: []string{"Requires the management plugin.", "Messages are read only by an explicit peek (management API get with requeue, which marks them redelivered) or a redrive change over AMQP.", "Users, permissions, policies and shovels are not managed."},
		CatalogIDs:  []string{"CAP-INT-057", "CAP-DAT-009", "CAP-DAT-010"},
	}
}

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := newClient(provider.Connection{Config: m})
	return err
}

// Health reads the overview.
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	c, err := newClient(cn)
	if err != nil {
		return err
	}
	_, err = c.do(ctx, "GET", "/overview", nil, nil)
	return err
}

type queue struct {
	Name      string         `json:"name"`
	Vhost     string         `json:"vhost"`
	Durable   bool           `json:"durable"`
	Type      string         `json:"type"`
	Arguments map[string]any `json:"arguments"`
	Messages  int64          `json:"messages"`
	Consumers int64          `json:"consumers"`
	State     string         `json:"state"`
	Node      string         `json:"node"`
}

// Discover reads the overview, nodes, vhosts, queues, exchanges and bindings.
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	c, err := newClient(cn)
	if err != nil {
		return nil, err
	}
	var ov struct {
		ClusterName     string `json:"cluster_name"`
		RabbitMQVersion string `json:"rabbitmq_version"`
		ErlangVersion   string `json:"erlang_version"`
	}
	if _, err := c.do(ctx, "GET", "/overview", nil, &ov); err != nil {
		return nil, err
	}
	cl := "amqp://" + ov.ClusterName
	o := &provider.Observation{ObservedAt: time.Now().UTC(), Coverage: map[string]any{"source": "management API", "not_inspected": []string{"messages", "users", "policies"}}}
	rel := func(a, b, typ, m string) {
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: a, DstRef: b, Type: typ, Method: m, Confidence: 1})
	}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "rabbitmq.cluster", Name: ov.ClusterName, ProviderRef: cl,
		Attrs: map[string]any{"version": ov.RabbitMQVersion, "erlang": ov.ErlangVersion}})
	var nodes []struct {
		Name      string `json:"name"`
		Running   bool   `json:"running"`
		MemUsed   int64  `json:"mem_used"`
		MemLimit  int64  `json:"mem_limit"`
		MemAlarm  bool   `json:"mem_alarm"`
		DiskAlarm bool   `json:"disk_free_alarm"`
	}
	if _, err := c.do(ctx, "GET", "/nodes", nil, &nodes); err == nil {
		for _, n := range nodes {
			ref := cl + "/node/" + n.Name
			o.Entities = append(o.Entities, provider.EntityObservation{Type: "rabbitmq.node", Name: n.Name, ProviderRef: ref,
				ObservedState: map[string]any{"running": n.Running, "mem_used": n.MemUsed, "mem_limit": n.MemLimit, "mem_alarm": n.MemAlarm, "disk_alarm": n.DiskAlarm}})
			rel(cl, ref, "contains", provider.MethodObservedRuntime)
		}
	}
	var vhosts []struct {
		Name string `json:"name"`
	}
	if _, err := c.do(ctx, "GET", "/vhosts", nil, &vhosts); err != nil {
		return nil, err
	}
	for _, v := range vhosts {
		ref := cl + "/vhost/" + url.PathEscape(v.Name)
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "rabbitmq.vhost", Name: v.Name, ProviderRef: ref})
		rel(cl, ref, "contains", provider.MethodObservedConfig)
	}
	var queues []queue
	if _, err := c.do(ctx, "GET", "/queues", nil, &queues); err != nil {
		return nil, err
	}
	qref := func(vh, name string) string { return cl + "/vhost/" + url.PathEscape(vh) + "/queue/" + name }
	for _, q := range queues {
		ref := qref(q.Vhost, q.Name)
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "topic", Name: q.Vhost + " " + q.Name, ProviderRef: ref,
			Attrs:         map[string]any{"kind": "rabbitmq.queue", "queue_type": q.Type, "durable": q.Durable, "vhost": q.Vhost},
			ObservedState: map[string]any{"messages": q.Messages, "consumers": q.Consumers, "state": q.State}})
		rel(cl+"/vhost/"+url.PathEscape(q.Vhost), ref, "contains", provider.MethodObservedConfig)
	}
	var bindings []struct {
		Source, Vhost, Destination string
		DestinationType            string `json:"destination_type"`
		RoutingKey                 string `json:"routing_key"`
	}
	if _, err := c.do(ctx, "GET", "/bindings", nil, &bindings); err == nil {
		for _, b := range bindings {
			if b.Source == "" || b.DestinationType != "queue" {
				continue
			}
			rel(cl+"/vhost/"+url.PathEscape(b.Vhost)+"/exchange/"+b.Source, qref(b.Vhost, b.Destination), "routes_to", provider.MethodObservedConfig)
		}
	}
	return o, nil
}

type params struct {
	vhost, queue, typ, dlx string
	maxLen                 int
}

func parse(r provider.ChangeRequest) (params, error) {
	p := params{vhost: provider.StringParam(r.Params, "vhost"), queue: provider.StringParam(r.Params, "queue"), typ: provider.StringParam(r.Params, "type"),
		dlx: provider.StringParam(r.Params, "dead_letter_exchange"), maxLen: provider.IntParam(r.Params, "max_length", 0)}
	if p.vhost == "" {
		p.vhost = "/"
	}
	if p.typ == "" {
		p.typ = "quorum"
	}
	if !nameRe.MatchString(p.queue) || strings.HasPrefix(p.queue, "amq.") {
		return p, provider.Business("queue must be a simple name not starting with amq.")
	}
	if len(p.vhost) > 200 || strings.ContainsAny(p.vhost, "\n\r") {
		return p, provider.Business("invalid vhost")
	}
	if p.typ != "classic" && p.typ != "quorum" {
		return p, provider.Business("type must be classic or quorum")
	}
	if p.maxLen < 0 || (p.dlx != "" && !nameRe.MatchString(p.dlx)) {
		return p, provider.Business("invalid max_length or dead_letter_exchange")
	}
	if r.Operation != "rabbitmq.declare_queue" && r.Operation != "rabbitmq.delete_queue" && r.Operation != opRedrive {
		return p, provider.Business("unknown operation %q", r.Operation)
	}
	return p, nil
}

func (p params) path() string {
	return "/queues/" + url.PathEscape(p.vhost) + "/" + url.PathEscape(p.queue)
}

func (p params) args() map[string]any {
	a := map[string]any{"x-queue-type": p.typ}
	if p.maxLen > 0 {
		a["x-max-length"] = p.maxLen
	}
	if p.dlx != "" {
		a["x-dead-letter-exchange"] = p.dlx
	}
	return a
}

func sameArgs(want map[string]any, got map[string]any) bool {
	for k, v := range want {
		if fmt.Sprint(got[k]) != fmt.Sprint(v) {
			return false
		}
	}
	return true
}

func (c *client) queue(ctx context.Context, p params) (*queue, error) {
	var q queue
	code, err := c.do(ctx, "GET", p.path(), nil, &q)
	if err != nil {
		return nil, err
	}
	if code == 404 {
		return nil, nil
	}
	return &q, nil
}

// Plan reads the queue.
func (p *Provider) Plan(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	ps, err := parse(r)
	if err != nil {
		return nil, err
	}
	c, err := newClient(cn)
	if err != nil {
		return nil, err
	}
	if r.Operation == opRedrive {
		return planRedrive(ctx, cn, c, ps, r)
	}
	q, err := c.queue(ctx, ps)
	if err != nil {
		return nil, err
	}
	ref := c.base + "/vhost/" + url.PathEscape(ps.vhost) + "/queue/" + ps.queue
	pl := &provider.Plan{Exact: true, TargetRef: ref}
	noop := func(d string) (*provider.Plan, error) {
		pl.Noop = true
		pl.Changes = []provider.PlannedChange{{Action: "noop", Type: "rabbitmq.queue", ProviderRef: ref, Detail: d}}
		return pl, nil
	}
	if r.Operation == "rabbitmq.declare_queue" {
		if q != nil {
			if !sameArgs(ps.args(), q.Arguments) {
				return nil, provider.WithCode(provider.Business("queue %s exists with different arguments %v; RabbitMQ cannot change them in place", ps.queue, q.Arguments), provider.CodeConflict)
			}
			return noop("exists")
		}
		pl.Statements = []string{fmt.Sprintf("PUT /api%s %v", ps.path(), ps.args())}
		pl.Changes = []provider.PlannedChange{{Action: "create", Type: "rabbitmq.queue", ProviderRef: ref, Detail: ps.typ}}
		return pl, nil
	}
	if q == nil {
		return noop("already absent")
	}
	if (q.Messages > 0 || q.Consumers > 0) && !provider.BoolParam(r.Params, "force", false) {
		return nil, provider.Business("queue %s has %d messages and %d consumers; set force to delete it anyway", ps.queue, q.Messages, q.Consumers)
	}
	content := "empty queue" // the count moves on a live queue, so it is a fact and not part of the plan
	if q.Messages > 0 {
		content = "queue with messages"
	}
	pl.Statements = []string{"DELETE /api" + ps.path()}
	pl.Changes = []provider.PlannedChange{{Action: "delete", Type: "rabbitmq.queue", ProviderRef: ref, Detail: content}}
	pl.Facts = map[string]any{"previous_arguments": q.Arguments, "messages": q.Messages}
	if q.Messages > 0 {
		pl.Warnings = append(pl.Warnings, fmt.Sprintf("%d messages will be lost", q.Messages))
	}
	return pl, nil
}

// Apply declares or deletes the queue.
func (p *Provider) Apply(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	ps, err := parse(r)
	if err != nil {
		return nil, err
	}
	c, err := newClient(cn)
	if err != nil {
		return nil, err
	}
	if r.Operation == opRedrive {
		return applyRedrive(ctx, cn, c, ps, r)
	}
	if r.Operation == "rabbitmq.declare_queue" {
		if _, err := c.do(ctx, "PUT", ps.path(), map[string]any{"durable": true, "auto_delete": false, "arguments": ps.args()}, nil); err != nil {
			return nil, err
		}
	} else {
		path := ps.path()
		if !provider.BoolParam(r.Params, "force", false) {
			path += "?if-empty=true&if-unused=true"
		}
		if _, err := c.do(ctx, "DELETE", path, nil, nil); err != nil {
			return nil, err
		}
	}
	return &provider.ApplyResult{Applied: true, Output: []string{r.Operation + " " + ps.vhost + " " + ps.queue}}, nil
}

// Verify reads the queue again.
func (p *Provider) Verify(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	ps, err := parse(r)
	if err != nil {
		return nil, err
	}
	c, err := newClient(cn)
	if err != nil {
		return nil, err
	}
	if r.Operation == opRedrive {
		return verifyRedrive(ctx, cn, c, ps, r)
	}
	q, err := c.queue(ctx, ps)
	if err != nil {
		return nil, err
	}
	var ok bool
	var name, detail string
	if r.Operation == "rabbitmq.declare_queue" {
		ok = q != nil && q.Durable && sameArgs(ps.args(), q.Arguments)
		name = "queue declared as requested"
		if q != nil {
			detail = fmt.Sprintf("durable=%v arguments=%v", q.Durable, q.Arguments)
		} else {
			detail = "not found"
		}
	} else {
		ok, name, detail = q == nil, "queue is gone", fmt.Sprintf("present=%v", q != nil)
	}
	out := provider.Verified
	if !ok {
		out = provider.VerifyFailed
	}
	return &provider.VerifyResult{Outcome: out, Checks: []provider.Check{{Name: name, Passed: ok, Detail: detail}}}, nil
}
