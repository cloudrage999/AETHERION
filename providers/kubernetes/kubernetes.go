// Package kubernetes is the first-party Kubernetes provider. It talks to the API server
// directly (no kubectl), discovers clusters, nodes, namespaces, workloads, networking,
// storage, quotas and GitOps objects, and changes clusters only through server-side apply,
// scale and delete operations that are planned with a server dry run and verified
// independently, including rollout readiness.
package kubernetes

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
)

// Name is the provider identifier.
const Name = "kubernetes"

// Provider implements provider.Provider for Kubernetes.
type Provider struct {
	// PollInterval is how often verification re-reads rollout status.
	PollInterval time.Duration
}

// New returns a provider.
func New() *Provider { return &Provider{PollInterval: 2 * time.Second} }

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	wait := provider.ParamSpec{Name: "wait_seconds", Type: "int", Default: 60, Description: "How long verification waits for rollouts or deletion (0-600)"}
	kinds := []string{}
	for _, k := range applyKinds {
		kinds = append(kinds, k.Kind)
	}
	return provider.Capabilities{
		Name: Name, DisplayName: "Kubernetes", Category: "compute", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"k3s v1.31"},
		Discover:       provider.Supported,
		Config: []provider.ParamSpec{
			{Name: "server", Type: "string", Required: true, Description: "API server URL, https://host:port"},
			{Name: "ca_cert", Type: "string", Description: "PEM CA bundle of the API server (empty = system roots)"},
			{Name: "tls_server_name", Type: "string", Description: "Server name to verify, when it differs from the URL host"},
			{Name: "namespaces", Type: "string_list", Description: "Namespaces this connection may read and change (empty = all the token can see)"},
			{Name: "allow_cluster_scoped", Type: "bool", Default: false, Description: "Allow creating and deleting namespaces"},
		},
		SecretHint: "A service account bearer token, stored as a secret reference. Grant it only the namespaces and verbs you want AETHERION to use.",
		Operations: append([]provider.OperationSpec{
			{Name: "kubernetes.apply", Title: "Apply manifest (server-side apply)", Support: provider.SupportedWithLimits, BaseRisk: "medium",
				Description: "Server-side applies up to 50 objects with field manager aetherion. The plan is a server dry run with admission; verification re-runs the dry run to prove no difference remains and waits for workload rollouts.",
				Idempotent:  true, PlanExact: true, Rollback: "apply the previous objects recorded in the plan (facts.previous) as a new change; new objects are removed with kubernetes.delete",
				Undo: provider.UndoBy("kubernetes.apply", "manifest=$fact:previous_manifest", "namespace=$?param:namespace"),
				Params: []provider.ParamSpec{{Name: "manifest", Type: "string", Required: true, Description: "YAML or JSON, one or more documents"},
					{Name: "namespace", Type: "string", Description: "Namespace for objects that do not name one"}, wait},
				Limitations: []string{"kinds: " + strings.Join(sortedStrings(kinds), ", "), "Secrets are refused: create them from the secret store",
					"field conflicts with other managers are reported, never forced", "objects in a namespace created by the same change are planned without a dry run"}},
			{Name: "kubernetes.scale", Title: "Scale workload", Support: provider.Supported, BaseRisk: "low",
				Description: "Sets replicas of a Deployment or StatefulSet through the scale subresource and waits for the rollout.", Idempotent: true, PlanExact: true,
				Rollback: "scale back to the replica count recorded in the plan",
				Undo:     provider.UndoBy("kubernetes.scale", "kind", "namespace", "name", "replicas=$fact:current_replicas"),
				Params: []provider.ParamSpec{{Name: "kind", Type: "string", Required: true, Enum: []string{"Deployment", "StatefulSet"}},
					{Name: "namespace", Type: "string", Required: true}, {Name: "name", Type: "string", Required: true}, {Name: "replicas", Type: "int", Required: true}, wait},
				Limitations: []string{"an autoscaler targeting the workload may change replicas again; verification reports it"}},
			{Name: "kubernetes.delete", Title: "Delete object", Support: provider.Supported, BaseRisk: "high", Destructive: true,
				Description: "Deletes one object with foreground propagation and verifies it is gone.", Idempotent: true, PlanExact: true,
				Rollback: "re-apply the object recorded in the plan (facts.previous); data in deleted volumes is not recoverable",
				Params:   []provider.ParamSpec{{Name: "kind", Type: "string", Required: true}, {Name: "namespace", Type: "string"}, {Name: "name", Type: "string", Required: true}, wait}},
		}, gpuOps()...),
		Limitations: []string{
			"Bearer-token authentication only; client certificates and exec plugins are not supported.",
			"Secret objects are never read: discovery lists no secrets and certificate expiry is not inspected.",
			"Pods are summarised through their workloads, not listed one by one.",
			"GitOps objects (Argo CD Applications, Flux Kustomizations and HelmReleases) are discovered when their CRDs exist; syncs are not triggered.",
			"Tested against k3s v1.31 in CI; other distributions are unverified.",
		},
		CatalogIDs: []string{"CAP-INF-006", "CAP-INF-007", "CAP-INT-020", "CAP-INT-022", "CAP-INT-023"},
	}
}

func sortedStrings(s []string) []string {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
	return s
}

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := parseConfig(m)
	return err
}

func host(c *client) string {
	u, _ := url.Parse(c.cfg.server)
	return u.Host
}

// Health checks that the API server answers and accepts the token.
func (p *Provider) Health(ctx context.Context, conn provider.Connection) error {
	c, err := newClient(conn)
	if err != nil {
		return err
	}
	if _, err := c.getJSON(ctx, "/version"); err != nil {
		return classify(err)
	}
	if _, err := c.do(ctx, "GET", "/api/v1/namespaces?limit=1", nil, ""); err != nil {
		if len(c.cfg.namespaces) > 0 && strings.Contains(err.Error(), "403") {
			_, err = c.do(ctx, "GET", "/api/v1/namespaces/"+c.cfg.namespaces[0]+"/configmaps?limit=1", nil, "")
		}
		if err != nil {
			return classify(err)
		}
	}
	return nil
}

func meta(o map[string]any) (ns, name string, labels map[string]any) {
	m, _ := o["metadata"].(map[string]any)
	ns, _ = m["namespace"].(string)
	name, _ = m["name"].(string)
	labels, _ = m["labels"].(map[string]any)
	return
}

func num(v any) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case int:
		return float64(x)
	case json.Number:
		f, _ := x.Float64()
		return f
	}
	return 0
}

// ---- change operations ----

func waitParam(r provider.ChangeRequest) (time.Duration, error) {
	w := provider.IntParam(r.Params, "wait_seconds", 60)
	if w < 0 || w > 600 {
		return 0, provider.Business("wait_seconds must be 0-600")
	}
	return time.Duration(w) * time.Second, nil
}

// target is the single object of scale and delete.
func target(c *client, r provider.ChangeRequest) (object, error) {
	k, ok := kindByName(provider.StringParam(r.Params, "kind"))
	if !ok {
		return object{}, provider.Business("unsupported kind %q", provider.StringParam(r.Params, "kind"))
	}
	name, ns := provider.StringParam(r.Params, "name"), provider.StringParam(r.Params, "namespace")
	if !dnsSubdomain.MatchString(name) {
		return object{}, provider.Business("name is not a valid Kubernetes name")
	}
	if k.Namespaced {
		if !dnsLabel.MatchString(ns) {
			return object{}, provider.Business("namespace is required for %s", k.Kind)
		}
		if !c.cfg.allowsNamespace(ns) {
			return object{}, provider.Business("namespace %s is outside this connection's allowed namespaces", ns)
		}
	} else {
		ns = ""
		if !c.cfg.cluster {
			return object{}, provider.Business("%s is cluster-scoped; the connection does not allow cluster-scoped changes", k.Kind)
		}
		if k.Kind == "Namespace" && !c.cfg.allowsNamespace(name) {
			return object{}, provider.Business("namespace %s is outside this connection's allowed namespaces", name)
		}
	}
	if r.Operation == "kubernetes.scale" && k.Kind != "Deployment" && k.Kind != "StatefulSet" {
		return object{}, provider.Business("only Deployments and StatefulSets can be scaled")
	}
	return object{kind: k, ns: ns, name: name}, nil
}

// Plan computes the exact effect with a server dry run.
func (p *Provider) Plan(ctx context.Context, conn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	r, err := expand(r)
	if err != nil {
		return nil, err
	}
	c, err := newClient(conn)
	if err != nil {
		return nil, err
	}
	if _, err := waitParam(r); err != nil {
		return nil, err
	}
	switch r.Operation {
	case "kubernetes.apply":
		return p.planApply(ctx, c, r)
	case "kubernetes.scale":
		return p.planScale(ctx, c, r)
	case "kubernetes.delete":
		return p.planDelete(ctx, c, r)
	}
	return nil, provider.Business("unknown operation %q", r.Operation)
}

func (p *Provider) planApply(ctx context.Context, c *client, r provider.ChangeRequest) (*provider.Plan, error) {
	objs, warnings, risk, err := parseManifest(provider.StringParam(r.Params, "manifest"), provider.StringParam(r.Params, "namespace"), c.cfg)
	if err != nil {
		return nil, err
	}
	pl := &provider.Plan{Exact: true, Noop: true, Warnings: warnings, Facts: map[string]any{"risk": risk, "objects": len(objs), "field_manager": FieldManager}}
	newNS := map[string]bool{}
	var previous []map[string]any
	for _, o := range objs {
		ref := o.ref(host(c))
		if pl.TargetRef == "" {
			pl.TargetRef = ref
		}
		live, err := c.getJSON(ctx, o.kind.path(o.ns, o.name))
		if err != nil && !isNotFound(err) {
			return nil, classify(err)
		}
		exists := err == nil
		if !exists && o.kind.Kind == "Namespace" {
			newNS[o.name] = true
		}
		pl.Statements = append(pl.Statements, fmt.Sprintf("server-side apply %s (field manager %s)", o, FieldManager))
		if !exists && newNS[o.ns] {
			pl.Exact = false
			pl.Noop = false
			pl.Changes = append(pl.Changes, provider.PlannedChange{Action: "create", Type: "k8s." + strings.ToLower(o.kind.Kind), ProviderRef: ref,
				Detail: "created in a namespace this change creates; not dry-run"})
			continue
		}
		res, err := c.apply(ctx, o.kind, o.ns, o.name, o.body, true)
		if err != nil {
			return nil, classify(err)
		}
		if !exists {
			pl.Noop = false
			pl.Changes = append(pl.Changes, provider.PlannedChange{Action: "create", Type: "k8s." + strings.ToLower(o.kind.Kind), ProviderRef: ref})
			continue
		}
		var paths []string
		diffPaths("", comparable(live), comparable(res), &paths)
		if len(paths) == 0 {
			pl.Changes = append(pl.Changes, provider.PlannedChange{Action: "noop", Type: "k8s." + strings.ToLower(o.kind.Kind), ProviderRef: ref})
			continue
		}
		pl.Noop = false
		if len(paths) > 10 {
			paths = append(paths[:10], fmt.Sprintf("and %d more", len(paths)-10))
		}
		pl.Changes = append(pl.Changes, provider.PlannedChange{Action: "update", Type: "k8s." + strings.ToLower(o.kind.Kind), ProviderRef: ref, Detail: "changes " + strings.Join(paths, ", ")})
		previous = append(previous, comparable(live))
	}
	if len(previous) > 0 {
		pl.Facts["previous"] = previous
		if doc := undoManifest(pl, previous); doc != "" {
			pl.Facts["previous_manifest"] = doc
		}
	}
	return pl, nil
}

func (p *Provider) planScale(ctx context.Context, c *client, r provider.ChangeRequest) (*provider.Plan, error) {
	o, err := target(c, r)
	if err != nil {
		return nil, err
	}
	n := provider.IntParam(r.Params, "replicas", -1)
	if n < 0 || n > 1000 {
		return nil, provider.Business("replicas must be 0-1000")
	}
	sc, err := c.getJSON(ctx, o.kind.path(o.ns, o.name)+"/scale")
	if err != nil {
		return nil, classify(err)
	}
	cur := int(num(dig(sc, "spec")["replicas"]))
	ref := o.ref(host(c))
	pl := &provider.Plan{Exact: true, TargetRef: ref, Facts: map[string]any{"current_replicas": cur, "desired_replicas": n}}
	if cur == n {
		pl.Noop = true
		pl.Changes = []provider.PlannedChange{{Action: "noop", Type: "k8s." + strings.ToLower(o.kind.Kind), ProviderRef: ref}}
		return pl, nil
	}
	pl.Statements = []string{fmt.Sprintf("PATCH %s/scale spec.replicas=%d", o, n)}
	pl.Changes = []provider.PlannedChange{{Action: "update", Type: "k8s." + strings.ToLower(o.kind.Kind), ProviderRef: ref, Detail: fmt.Sprintf("replicas %d -> %d", cur, n)}}
	if n == 0 {
		pl.Warnings = append(pl.Warnings, "scaling to zero stops every replica")
	}
	return pl, nil
}

// undoManifest is what to apply to put the previous objects back, or "" when that would not undo
// the plan because it also creates objects.
func undoManifest(pl *provider.Plan, previous []map[string]any) string {
	for _, c := range pl.Changes {
		if c.Action == "create" {
			return ""
		}
	}
	docs := make([]string, len(previous))
	for i, o := range previous {
		b, err := json.Marshal(o)
		if err != nil {
			return ""
		}
		docs[i] = string(b)
	}
	return strings.Join(docs, "\n---\n")
}

func (p *Provider) planDelete(ctx context.Context, c *client, r provider.ChangeRequest) (*provider.Plan, error) {
	o, err := target(c, r)
	if err != nil {
		return nil, err
	}
	ref := o.ref(host(c))
	live, err := c.getJSON(ctx, o.kind.path(o.ns, o.name))
	if isNotFound(err) {
		return &provider.Plan{Exact: true, Noop: true, TargetRef: ref, Changes: []provider.PlannedChange{{Action: "noop", Type: "k8s." + strings.ToLower(o.kind.Kind), ProviderRef: ref, Detail: "already absent"}}}, nil
	}
	if err != nil {
		return nil, classify(err)
	}
	pl := &provider.Plan{Exact: true, TargetRef: ref, Statements: []string{fmt.Sprintf("DELETE %s (propagation Foreground)", o)},
		Changes: []provider.PlannedChange{{Action: "delete", Type: "k8s." + strings.ToLower(o.kind.Kind), ProviderRef: ref}},
		Facts:   map[string]any{"previous": comparable(live)}}
	switch o.kind.Kind {
	case "Namespace":
		pl.Warnings = append(pl.Warnings, "deleting a namespace deletes everything in it")
	case "PersistentVolumeClaim", "StatefulSet":
		pl.Warnings = append(pl.Warnings, "volume data may be deleted with the claim, depending on the storage class reclaim policy")
	}
	return pl, nil
}

// Apply performs the change. Its result is never treated as proof of success.
func (p *Provider) Apply(ctx context.Context, conn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	r, err := expand(r)
	if err != nil {
		return nil, err
	}
	c, err := newClient(conn)
	if err != nil {
		return nil, err
	}
	switch r.Operation {
	case "kubernetes.apply":
		objs, _, _, err := parseManifest(provider.StringParam(r.Params, "manifest"), provider.StringParam(r.Params, "namespace"), c.cfg)
		if err != nil {
			return nil, err
		}
		out := &provider.ApplyResult{}
		for _, o := range objs {
			res, err := c.apply(ctx, o.kind, o.ns, o.name, o.body, false)
			if err != nil {
				if len(out.Output) > 0 {
					out.Output = append(out.Output, fmt.Sprintf("stopped at %s: %v", o, err))
					out.Applied = true
					return out, nil // verification reports the partial state
				}
				return nil, classify(err)
			}
			md, _ := res["metadata"].(map[string]any)
			out.Output = append(out.Output, fmt.Sprintf("applied %s (generation %v)", o, md["generation"]))
			out.Applied = true
		}
		return out, nil
	case "kubernetes.scale":
		o, err := target(c, r)
		if err != nil {
			return nil, err
		}
		n := provider.IntParam(r.Params, "replicas", -1)
		body := fmt.Sprintf(`{"spec":{"replicas":%d}}`, n)
		if _, err := c.do(ctx, "PATCH", o.kind.path(o.ns, o.name)+"/scale?fieldManager="+FieldManager, []byte(body), "application/merge-patch+json"); err != nil {
			return nil, classify(err)
		}
		return &provider.ApplyResult{Applied: true, Output: []string{fmt.Sprintf("%s scaled to %d", o, n)}}, nil
	case "kubernetes.delete":
		o, err := target(c, r)
		if err != nil {
			return nil, err
		}
		_, err = c.do(ctx, "DELETE", o.kind.path(o.ns, o.name), []byte(`{"propagationPolicy":"Foreground"}`), "application/json")
		if isNotFound(err) {
			return &provider.ApplyResult{Applied: false, Output: []string{o.String() + " was already absent"}}, nil
		}
		if err != nil {
			return nil, classify(err)
		}
		return &provider.ApplyResult{Applied: true, Output: []string{"deletion of " + o.String() + " requested"}}, nil
	}
	return nil, provider.Business("unknown operation %q", r.Operation)
}

// rollout reports whether a workload's current generation is fully rolled out and ready.
func rollout(kind string, live map[string]any) (bool, string) {
	md, _ := live["metadata"].(map[string]any)
	st, _ := live["status"].(map[string]any)
	spec, _ := live["spec"].(map[string]any)
	gen, obs := num(md["generation"]), num(st["observedGeneration"])
	if obs < gen {
		return false, fmt.Sprintf("controller has not observed generation %v yet (observed %v)", gen, obs)
	}
	switch kind {
	case "Deployment":
		want := 1.0
		if v, ok := spec["replicas"]; ok {
			want = num(v)
		}
		up, avail := num(st["updatedReplicas"]), num(st["availableReplicas"])
		return up >= want && avail >= want, fmt.Sprintf("replicas desired %v, updated %v, available %v", want, up, avail)
	case "StatefulSet":
		want := 1.0
		if v, ok := spec["replicas"]; ok {
			want = num(v)
		}
		up, ready := num(st["updatedReplicas"]), num(st["readyReplicas"])
		return up >= want && ready >= want, fmt.Sprintf("replicas desired %v, updated %v, ready %v", want, up, ready)
	case "DaemonSet":
		want, up, ready := num(st["desiredNumberScheduled"]), num(st["updatedNumberScheduled"]), num(st["numberReady"])
		return up >= want && ready >= want, fmt.Sprintf("pods desired %v, updated %v, ready %v", want, up, ready)
	}
	return true, ""
}

// Verify re-reads the cluster independently of what Apply reported.
func (p *Provider) Verify(ctx context.Context, conn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	r, err := expand(r)
	if err != nil {
		return nil, err
	}
	c, err := newClient(conn)
	if err != nil {
		return nil, err
	}
	wait, err := waitParam(r)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(wait)
	poll := p.PollInterval
	if poll <= 0 {
		poll = 2 * time.Second
	}
	sleep := func() bool {
		if time.Now().After(deadline) {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(poll):
			return true
		}
	}
	res := &provider.VerifyResult{}
	configOK, readyOK := true, true
	add := func(name string, ok bool, detail string) {
		res.Checks = append(res.Checks, provider.Check{Name: name, Passed: ok, Detail: detail})
	}
	waitReady := func(o object) {
		if !o.kind.Workload {
			return
		}
		for {
			live, err := c.getJSON(ctx, o.kind.path(o.ns, o.name))
			if err != nil {
				readyOK = false
				add(o.String()+" rolled out", false, err.Error())
				return
			}
			ok, detail := rollout(o.kind.Kind, live)
			if ok {
				add(o.String()+" rolled out", true, detail)
				return
			}
			if !sleep() {
				readyOK = false
				add(o.String()+" rolled out", false, detail+fmt.Sprintf(" after waiting %s", wait))
				return
			}
		}
	}
	switch r.Operation {
	case "kubernetes.apply":
		objs, _, _, err := parseManifest(provider.StringParam(r.Params, "manifest"), provider.StringParam(r.Params, "namespace"), c.cfg)
		if err != nil {
			return nil, err
		}
		for _, o := range objs {
			live, err := c.getJSON(ctx, o.kind.path(o.ns, o.name))
			if isNotFound(err) {
				configOK = false
				add(o.String()+" exists", false, "not found")
				continue
			}
			if err != nil {
				return nil, classify(err)
			}
			again, err := c.apply(ctx, o.kind, o.ns, o.name, o.body, true)
			if err != nil {
				configOK = false
				add(o.String()+" matches the manifest", false, "dry-run apply failed: "+err.Error())
				continue
			}
			var paths []string
			diffPaths("", comparable(live), comparable(again), &paths)
			if len(paths) > 0 {
				configOK = false
				add(o.String()+" matches the manifest", false, "a fresh dry-run apply would still change "+strings.Join(paths, ", "))
				continue
			}
			add(o.String()+" matches the manifest", true, "a fresh server-side dry-run apply produces no difference")
			waitReady(o)
		}
	case "kubernetes.scale":
		o, err := target(c, r)
		if err != nil {
			return nil, err
		}
		n := provider.IntParam(r.Params, "replicas", -1)
		sc, err := c.getJSON(ctx, o.kind.path(o.ns, o.name)+"/scale")
		if err != nil {
			return nil, classify(err)
		}
		got := int(num(dig(sc, "spec")["replicas"]))
		configOK = got == n
		add("desired replicas", configOK, fmt.Sprintf("spec.replicas=%d, wanted %d", got, n))
		if configOK {
			waitReady(o)
		}
	case "kubernetes.delete":
		o, err := target(c, r)
		if err != nil {
			return nil, err
		}
		for {
			live, err := c.getJSON(ctx, o.kind.path(o.ns, o.name))
			if isNotFound(err) {
				add(o.String()+" is gone", true, "the API server returns 404")
				break
			}
			if err != nil {
				return nil, classify(err)
			}
			if !sleep() {
				md, _ := live["metadata"].(map[string]any)
				if md["deletionTimestamp"] != nil {
					readyOK = false
					add(o.String()+" is gone", false, fmt.Sprintf("deletion is in progress after %s (finalizers: %v)", wait, md["finalizers"]))
				} else {
					configOK = false
					add(o.String()+" is gone", false, "the object still exists and is not being deleted")
				}
				break
			}
		}
	default:
		return nil, provider.Business("unknown operation %q", r.Operation)
	}
	switch {
	case !configOK:
		res.Outcome = provider.VerifyFailed
	case !readyOK:
		res.Outcome = provider.PartiallyApplied
	default:
		res.Outcome = provider.Verified
	}
	return res, nil
}
