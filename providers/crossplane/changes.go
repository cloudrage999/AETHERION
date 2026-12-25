package crossplane

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/kubeapi"
)

type request struct {
	op, kind, name, pkg, apiVersion, namespace string
	spec                                       map[string]any
}

func parse(r provider.ChangeRequest) (request, error) {
	q := request{op: r.Operation, kind: provider.StringParam(r.Params, "kind"), name: provider.StringParam(r.Params, "name"),
		pkg: provider.StringParam(r.Params, "package"), apiVersion: provider.StringParam(r.Params, "api_version"), namespace: provider.StringParam(r.Params, "namespace")}
	q.spec, _ = r.Params["spec"].(map[string]any)
	if !nameRe.MatchString(q.name) {
		return q, provider.Business("name must be a lowercase DNS name")
	}
	switch q.op {
	case "crossplane.install_package", "crossplane.remove_package":
		if pkgPlural[q.kind] == "" {
			return q, provider.Business("kind must be provider, function or configuration")
		}
		if q.op == "crossplane.install_package" && !pinnedRe.MatchString(q.pkg) {
			return q, provider.Business("package must be an OCI reference pinned by a version tag or digest, such as xpkg.crossplane.io/crossplane-contrib/provider-aws-s3:v2.0.0")
		}
	case "crossplane.create_resource", "crossplane.delete_resource":
		g, v, ok := strings.Cut(q.apiVersion, "/")
		if !ok || !groupRe.MatchString(g) || v == "" || strings.HasSuffix(g, "crossplane.io") {
			return q, provider.Business("api_version must be the group/version of a composite resource definition")
		}
		if q.kind == "" || strings.ContainsAny(q.kind, "/ ") {
			return q, provider.Business("kind is required")
		}
		if q.namespace != "" && !nameRe.MatchString(q.namespace) {
			return q, provider.Business("namespace is not a valid name")
		}
		if q.op == "crossplane.create_resource" && q.spec == nil {
			return q, provider.Business("spec is required")
		}
		if q.spec != nil {
			if _, ok := q.spec["crossplane"]; ok {
				return q, provider.Business("spec.crossplane is set by Crossplane, not by requests")
			}
		}
	default:
		return q, provider.Business("unknown operation %q", q.op)
	}
	return q, nil
}

type target struct {
	path, collection, ref string
	x                     *xrd
}

func (k *conn) resolve(ctx context.Context, q request) (target, error) {
	root := "crossplane://" + strings.TrimPrefix(k.c.Cfg.Server, "https://")
	if plural := pkgPlural[q.kind]; plural != "" && strings.Contains(q.op, "package") {
		return target{path: kubeapi.Path(pkgGV, "", plural, q.name), collection: kubeapi.Path(pkgGV, "", plural, ""), ref: root + "/" + q.kind + "/" + q.name}, nil
	}
	xs, err := xrds(ctx, k.c)
	if err != nil {
		return target{}, kubeapi.Classify(err)
	}
	g, v, _ := strings.Cut(q.apiVersion, "/")
	for i := range xs {
		x := xs[i]
		if x.group != g || x.kind != q.kind {
			continue
		}
		if !x.offered {
			return target{}, provider.Business("composite resource definition %s is not established yet", x.name)
		}
		if x.version != v {
			return target{}, provider.Business("%s is served as version %s, not %s", x.name, x.version, v)
		}
		ns := ""
		if x.namespaced() {
			if q.namespace == "" {
				return target{}, provider.Business("%s is namespaced: give namespace", q.kind)
			}
			if !k.c.Cfg.Allows(q.namespace) {
				return target{}, provider.WithCode(provider.Business("namespace %s is outside this connection's namespaces", q.namespace), provider.CodeAuth)
			}
			ns = q.namespace
		} else if q.namespace != "" {
			return target{}, provider.Business("%s is cluster-scoped: leave namespace out", q.kind)
		}
		return target{path: kubeapi.Path(q.apiVersion, ns, x.plural, q.name), collection: kubeapi.Path(q.apiVersion, ns, x.plural, ""),
			ref: root + "/" + g + "/" + q.kind + "/" + strings.Trim(ns+"/"+q.name, "/"), x: &x}, nil
	}
	return target{}, provider.WithCode(provider.Business("no composite resource definition offers %s %s", q.apiVersion, q.kind), provider.CodeNotFound)
}

func (q request) object(t target) map[string]any {
	labels := map[string]any{"app.kubernetes.io/managed-by": "aetherion"}
	if strings.Contains(q.op, "package") {
		kind := map[string]string{"provider": "Provider", "function": "Function", "configuration": "Configuration"}[q.kind]
		return map[string]any{"apiVersion": pkgGV, "kind": kind, "metadata": map[string]any{"name": q.name, "labels": labels},
			"spec": map[string]any{"package": q.pkg, "revisionActivationPolicy": "Automatic", "packagePullPolicy": "IfNotPresent"}}
	}
	meta := map[string]any{"name": q.name, "labels": labels}
	if t.x != nil && t.x.namespaced() {
		meta["namespace"] = q.namespace
	}
	return map[string]any{"apiVersion": q.apiVersion, "kind": q.kind, "metadata": meta, "spec": q.spec}
}

func (p *Provider) prepare(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*conn, request, target, map[string]any, error) {
	q, err := parse(r)
	if err != nil {
		return nil, q, target{}, nil, err
	}
	k, err := open(ctx, cn)
	if err != nil {
		return nil, q, target{}, nil, err
	}
	t, err := k.resolve(ctx, q)
	if err != nil {
		return nil, q, t, nil, err
	}
	cur, err := k.c.Get(ctx, t.path)
	if err != nil {
		return nil, q, t, nil, kubeapi.Classify(err)
	}
	return k, q, t, cur, nil
}

func ours(o map[string]any) bool {
	return kubeapi.Str(o, "metadata", "labels", "app.kubernetes.io/managed-by") == "aetherion"
}

// managedOf lists managed resources whose API group belongs to a provider package revision.
func (k *conn) providerInUse(ctx context.Context, cur map[string]any) (int, error) {
	rev := kubeapi.Str(cur, "status", "currentRevision")
	if rev == "" {
		return 0, nil
	}
	pr, err := k.c.Get(ctx, kubeapi.Path(pkgGV, "", "providerrevisions", rev))
	if err != nil || pr == nil {
		return 0, err
	}
	n := 0
	for _, o := range anyList(kubeapi.Field(pr, "status", "objectRefs")) {
		m, _ := o.(map[string]any)
		if m["kind"] != "CustomResourceDefinition" {
			continue
		}
		crd, err := k.c.Get(ctx, "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/"+fmt.Sprint(m["name"]))
		if err != nil || crd == nil {
			continue
		}
		g, plural := kubeapi.Str(crd, "spec", "group"), kubeapi.Str(crd, "spec", "names", "plural")
		for _, v := range anyList(kubeapi.Field(crd, "spec", "versions")) {
			vm, _ := v.(map[string]any)
			if vm["storage"] == true {
				items, err := k.c.List(ctx, kubeapi.Path(g+"/"+fmt.Sprint(vm["name"]), "", plural, ""))
				if err == nil {
					n += len(items)
				}
			}
		}
	}
	return n, nil
}

// Plan reads the current object and states the step; creation is dry-run on the API server.
func (p *Provider) Plan(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	k, q, t, cur, err := p.prepare(ctx, cn, r)
	if err != nil {
		return nil, err
	}
	typ := "crossplane." + q.kind
	if t.x != nil {
		typ = "crossplane.composite"
	}
	pl := &provider.Plan{Exact: true, TargetRef: t.ref, Facts: map[string]any{"exists": cur != nil}}
	noop := func(d string) (*provider.Plan, error) {
		pl.Noop = true
		pl.Changes = []provider.PlannedChange{{Action: "noop", Type: typ, ProviderRef: t.ref, Detail: d}}
		return pl, nil
	}
	if cur != nil {
		pl.Facts["previous_spec"] = cur["spec"]
	}
	switch q.op {
	case "crossplane.install_package", "crossplane.create_resource":
		if cur != nil {
			if !ours(cur) {
				return nil, provider.WithCode(provider.Business("%s exists and was not created by AETHERION", q.name), provider.CodeConflict)
			}
			if q.op == "crossplane.install_package" && kubeapi.Str(cur, "spec", "package") != q.pkg {
				pl.Changes = []provider.PlannedChange{{Action: "update", Type: typ, ProviderRef: t.ref, Detail: kubeapi.Str(cur, "spec", "package") + " -> " + q.pkg}}
				pl.Statements = []string{"PATCH " + t.path}
				return pl, nil
			}
			return noop("already present")
		}
		if _, err := k.c.Create(ctx, t.collection, q.object(t), true); err != nil {
			return nil, kubeapi.Classify(err)
		}
		pl.Changes = []provider.PlannedChange{{Action: "create", Type: typ, ProviderRef: t.ref}}
		pl.Statements = []string{"POST " + t.collection}
		if q.op == "crossplane.create_resource" {
			pl.Warnings = append(pl.Warnings, "provisions whatever the selected composition composes; cost and blast radius depend on it")
		}
	case "crossplane.remove_package", "crossplane.delete_resource":
		if cur == nil {
			return noop("already absent")
		}
		if q.op == "crossplane.remove_package" && q.kind == "provider" {
			n, err := k.providerInUse(ctx, cur)
			if err != nil {
				return nil, kubeapi.Classify(err)
			}
			if n > 0 {
				return nil, provider.Business("provider %s still has %d managed resources; delete them first", q.name, n)
			}
		}
		if q.op == "crossplane.delete_resource" {
			refs := anyList(kubeapi.Field(cur, "spec", "crossplane", "resourceRefs"), kubeapi.Field(cur, "spec", "resourceRefs"))
			pl.Facts["composed_resources"] = len(refs)
			pl.Warnings = append(pl.Warnings, fmt.Sprintf("Crossplane deletes the %d composed resources unless their deletion policy is Orphan", len(refs)))
		}
		pl.Changes = []provider.PlannedChange{{Action: "delete", Type: typ, ProviderRef: t.ref}}
		pl.Statements = []string{"DELETE " + t.path}
	}
	return pl, nil
}

// Apply re-reads and acts.
func (p *Provider) Apply(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	k, q, t, cur, err := p.prepare(ctx, cn, r)
	if err != nil {
		return nil, err
	}
	switch q.op {
	case "crossplane.install_package", "crossplane.create_resource":
		if cur != nil {
			if !ours(cur) {
				return nil, provider.WithCode(provider.Business("%s now exists and was not created by AETHERION", q.name), provider.CodeConflict)
			}
			if q.op == "crossplane.install_package" && kubeapi.Str(cur, "spec", "package") != q.pkg {
				if _, err := k.c.MergePatch(ctx, t.path, map[string]any{"spec": map[string]any{"package": q.pkg}}); err != nil {
					return nil, kubeapi.Classify(err)
				}
				return &provider.ApplyResult{Applied: true, Output: []string{"package set to " + q.pkg}}, nil
			}
			return &provider.ApplyResult{Applied: false, Output: []string{"already present"}}, nil
		}
		if _, err := k.c.Create(ctx, t.collection, q.object(t), false); err != nil {
			return nil, kubeapi.Classify(err)
		}
		return &provider.ApplyResult{Applied: true, Output: []string{"created " + q.name}}, nil
	default:
		if cur == nil {
			return &provider.ApplyResult{Applied: false, Output: []string{"already absent"}}, nil
		}
		if q.op == "crossplane.remove_package" && q.kind == "provider" {
			if n, err := k.providerInUse(ctx, cur); err != nil || n > 0 {
				if err == nil {
					err = provider.Business("provider now has %d managed resources; refusing", n)
				}
				return nil, err
			}
		}
		if err := k.c.Delete(ctx, t.path); err != nil {
			return nil, kubeapi.Classify(err)
		}
		return &provider.ApplyResult{Applied: true, Output: []string{"deleted " + q.name}}, nil
	}
}

// Verify waits for Crossplane's conditions (or for the object to be gone).
func (p *Provider) Verify(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	k, q, t, cur, err := p.prepare(ctx, cn, r)
	if err != nil {
		return nil, err
	}
	poll := p.Poll
	if poll <= 0 {
		poll = 3 * time.Second
	}
	deadline := time.Now().Add(k.wait)
	for {
		var ch []provider.Check
		switch q.op {
		case "crossplane.install_package":
			ch = []provider.Check{{Name: "package is installed", Passed: cur != nil && cond(cur, "Installed"), Detail: condDetail(cur, "Installed")},
				{Name: "package is healthy", Passed: cur != nil && cond(cur, "Healthy"), Detail: condDetail(cur, "Healthy")},
				{Name: "package reference", Passed: cur != nil && kubeapi.Str(cur, "spec", "package") == q.pkg}}
		case "crossplane.create_resource":
			ch = []provider.Check{{Name: "resource is synced", Passed: cur != nil && cond(cur, "Synced"), Detail: condDetail(cur, "Synced")},
				{Name: "resource is ready", Passed: cur != nil && cond(cur, "Ready"), Detail: condDetail(cur, "Ready")}}
		default:
			ch = []provider.Check{{Name: "object is gone", Passed: cur == nil}}
		}
		pass := true
		for _, c := range ch {
			pass = pass && c.Passed
		}
		if pass || time.Now().After(deadline) || ctx.Err() != nil {
			out := provider.Verified
			if !pass {
				out = provider.VerifyFailed
				ch = append(ch, provider.Check{Name: "reached within the wait", Passed: false, Detail: k.wait.String()})
			}
			return &provider.VerifyResult{Outcome: out, Checks: ch}, nil
		}
		select {
		case <-ctx.Done():
		case <-time.After(poll):
		}
		if cur, err = k.c.Get(ctx, t.path); err != nil {
			return nil, kubeapi.Classify(err)
		}
	}
}
