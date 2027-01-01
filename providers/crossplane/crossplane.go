// Package crossplane is the first-party Crossplane provider (CAP-INT-018). Crossplane turns a
// Kubernetes cluster into a control plane for cloud and on-premises infrastructure: packages
// (providers, functions, configurations) add managed resources, and composite resource
// definitions (XRDs) with compositions offer higher-level APIs. AETHERION discovers the
// packages with their health, the XRDs, compositions and composite resources with their Ready
// and Synced conditions, and through the change pipeline installs and removes packages (pinned
// by version or digest) and creates and deletes composite resources. Success is Crossplane
// reporting the package Healthy or the resource Ready and Synced, never that an object exists.
package crossplane

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/kubeapi"
)

// Name is the provider identifier.
const Name = "crossplane"

const (
	pkgGV = "pkg.crossplane.io/v1"
	xGV   = "apiextensions.crossplane.io/v1"
)

// Provider implements provider.Provider for Crossplane.
type Provider struct {
	Poll time.Duration
}

// New returns a provider.
func New() *Provider { return &Provider{Poll: 3 * time.Second} }

var (
	nameRe    = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)
	pinnedRe  = regexp.MustCompile(`^[a-z0-9.-]+(:[0-9]+)?(/[a-z0-9._-]+)+(:v?[0-9][A-Za-z0-9._-]*|@sha256:[a-f0-9]{64})$`)
	groupRe   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
	pkgPlural = map[string]string{"provider": "providers", "function": "functions", "configuration": "configurations"}
)

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	pk := []provider.ParamSpec{{Name: "kind", Type: "string", Required: true, Description: "provider, function or configuration"},
		{Name: "name", Type: "string", Required: true}}
	xr := []provider.ParamSpec{{Name: "api_version", Type: "string", Required: true, Description: "group/version of an XRD, such as platform.example.org/v1alpha1"},
		{Name: "kind", Type: "string", Required: true, Description: "Composite resource kind, such as XBucket"},
		{Name: "name", Type: "string", Required: true}, {Name: "namespace", Type: "string", Description: "For namespaced composite resources (Crossplane v2)"}}
	cfg := append([]provider.ParamSpec{}, kubeapi.ConfigParams...)
	cfg = append(cfg, provider.ParamSpec{Name: "wait_seconds", Type: "int", Default: 900, Description: "How long verification waits for Crossplane"})
	return provider.Capabilities{
		Name: Name, DisplayName: "Crossplane", Category: "infrastructure_as_code", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"Crossplane 2.0 CRDs on k3s 1.31 (controller simulated in this repository's tests; real Crossplane in the CI kind job)"},
		Discover:       provider.Supported, Config: cfg, SecretHint: kubeapi.SecretHint,
		Operations: []provider.OperationSpec{
			{Name: "crossplane.install_package", Title: "Install package", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "Installs a Crossplane provider, function or configuration from an OCI package pinned by version tag or digest; verified Installed and Healthy.",
				Rollback:    "crossplane.remove_package",
				Undo:        []provider.Undo{{Operation: "crossplane.install_package", Params: map[string]any{"kind": "$param:kind", "name": "$param:name", "package": "$fact:previous_spec.package"}}, {Operation: "crossplane.remove_package", Params: map[string]any{"kind": "$param:kind", "name": "$param:name"}, When: map[string]any{"$fact:exists": false}}}, Params: append(pk, provider.ParamSpec{Name: "package", Type: "string", Required: true, Description: "OCI reference with a version tag or digest"})},
			{Name: "crossplane.remove_package", Title: "Remove package", Support: provider.Supported, BaseRisk: "high", Destructive: true, Idempotent: true, PlanExact: true,
				Description: "Removes a package; refused for a provider while managed resources of its kinds exist.", Rollback: "crossplane.install_package with the recorded package",
				Undo: provider.UndoBy("crossplane.install_package", "kind", "name", "package=$fact:previous_spec.package"), Params: pk},
			{Name: "crossplane.create_resource", Title: "Create composite resource", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "Creates a composite resource of an offered XRD with the given spec; verified Ready and Synced. What it provisions depends on the composition.",
				Rollback:    "crossplane.delete_resource",
				Undo:        provider.UndoBy("crossplane.delete_resource", "api_version", "kind", "name", "namespace=$?param:namespace"), Params: append(xr, provider.ParamSpec{Name: "spec", Type: "map", Required: true})},
			{Name: "crossplane.delete_resource", Title: "Delete composite resource", Support: provider.Supported, BaseRisk: "high", Destructive: true, Idempotent: true, PlanExact: true,
				Description: "Deletes a composite resource; Crossplane then deletes what it composed (cloud resources included) unless their deletion policy is Orphan.",
				Rollback:    "crossplane.create_resource with the recorded spec", Params: xr},
		},
		Limitations: []string{"Crossplane itself, provider credentials (ProviderConfigs) and compositions are managed outside AETHERION; compositions are discovered, not edited.",
			"Packages must be pinned by version tag or digest; floating tags are refused.",
			"Composite resources only: managed resources are discovered through their composite, not created directly.",
			"In this repository's own test environment pods cannot start, so Crossplane's controllers are simulated against the real Crossplane CRDs on a real API server; the CI kind job runs real Crossplane."},
		CatalogIDs: []string{"CAP-INT-018"},
	}
}

type conn struct {
	c    *kubeapi.Client
	wait time.Duration
}

func open(ctx context.Context, cn provider.Connection) (*conn, error) {
	c, err := kubeapi.New(cn, "crossplane-provider")
	if err != nil {
		return nil, err
	}
	ok, err := c.Served(ctx, pkgGV)
	if err != nil {
		return nil, kubeapi.Classify(err)
	}
	if !ok {
		return nil, provider.Business("Crossplane is not installed on this cluster (pkg.crossplane.io/v1 is not served)")
	}
	w := provider.IntParam(cn.Config, "wait_seconds", 900)
	if w < 1 || w > 86400 {
		w = 900
	}
	return &conn{c: c, wait: time.Duration(w) * time.Second}, nil
}

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	if _, err := kubeapi.ParseConfig(m); err != nil {
		return provider.Permanent(err.Error(), nil)
	}
	return nil
}

// Health checks that Crossplane's APIs are served and every installed package is healthy.
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	k, err := open(ctx, cn)
	if err != nil {
		return err
	}
	var bad []string
	for kind, plural := range pkgPlural {
		items, err := k.c.List(ctx, kubeapi.Path(pkgGV, "", plural, ""))
		if err != nil {
			return kubeapi.Classify(err)
		}
		for _, it := range items {
			if !cond(it, "Healthy") {
				bad = append(bad, kind+" "+kubeapi.Str(it, "metadata", "name"))
			}
		}
	}
	if len(bad) > 0 {
		return provider.WithCode(provider.Transient("unhealthy Crossplane packages: "+strings.Join(bad, ", "), nil), provider.CodeUnavailable)
	}
	return nil
}

// cond reports whether a status condition of the type is True.
func cond(o map[string]any, typ string) bool {
	cs, _ := kubeapi.Field(o, "status", "conditions").([]any)
	for _, c := range cs {
		m, _ := c.(map[string]any)
		if m["type"] == typ {
			return m["status"] == "True"
		}
	}
	return false
}

func condDetail(o map[string]any, typ string) string {
	cs, _ := kubeapi.Field(o, "status", "conditions").([]any)
	for _, c := range cs {
		m, _ := c.(map[string]any)
		if m["type"] == typ {
			return fmt.Sprintf("%s=%v %v %v", typ, m["status"], m["reason"], m["message"])
		}
	}
	return typ + " not reported"
}

// xrdVersion is the served, referenceable version of an XRD and its plural and scope.
type xrd struct {
	name, group, kind, plural, version, scope string
	offered                                   bool
}

func xrds(ctx context.Context, c *kubeapi.Client) ([]xrd, error) {
	items, err := c.List(ctx, kubeapi.Path(xGV, "", "compositeresourcedefinitions", ""))
	if err != nil {
		return nil, err
	}
	var out []xrd
	for _, it := range items {
		x := xrd{name: kubeapi.Str(it, "metadata", "name"), group: kubeapi.Str(it, "spec", "group"), kind: kubeapi.Str(it, "spec", "names", "kind"),
			plural: kubeapi.Str(it, "spec", "names", "plural"), scope: kubeapi.Str(it, "spec", "scope"), offered: cond(it, "Established")}
		if x.scope == "" {
			x.scope = "LegacyCluster"
		}
		vs, _ := kubeapi.Field(it, "spec", "versions").([]any)
		for _, v := range vs {
			m, _ := v.(map[string]any)
			if m["referenceable"] == true {
				x.version, _ = m["name"].(string)
			}
		}
		out = append(out, x)
	}
	return out, nil
}

func (x xrd) namespaced() bool { return x.scope == "Namespaced" }

// Discover reads packages, XRDs, compositions and composite resources.
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	k, err := open(ctx, cn)
	if err != nil {
		return nil, err
	}
	root := "crossplane://" + strings.TrimPrefix(k.c.Cfg.Server, "https://")
	o := &provider.Observation{ObservedAt: time.Now().UTC(), Coverage: map[string]any{"not_inspected": []string{"managed resources directly", "provider configs", "package revisions"}}}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "crossplane.control_plane", Name: k.c.Cfg.Server, ProviderRef: root, ObservedState: map[string]any{"crds": true}})
	rel := func(a, b, t string) {
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: a, DstRef: b, Type: t, Method: provider.MethodObservedConfig, Confidence: 1})
	}
	for kind, plural := range pkgPlural {
		items, err := k.c.List(ctx, kubeapi.Path(pkgGV, "", plural, ""))
		if err != nil {
			return nil, kubeapi.Classify(err)
		}
		for _, it := range items {
			n := kubeapi.Str(it, "metadata", "name")
			ref := root + "/" + kind + "/" + n
			o.Entities = append(o.Entities, provider.EntityObservation{Type: "crossplane." + kind, Name: n, ProviderRef: ref,
				Attrs:         map[string]any{"package": kubeapi.Str(it, "spec", "package"), "current_revision": kubeapi.Str(it, "status", "currentRevision")},
				ObservedState: map[string]any{"installed": cond(it, "Installed"), "healthy": cond(it, "Healthy")}})
			rel(root, ref, "contains")
		}
	}
	comps, err := k.c.List(ctx, kubeapi.Path(xGV, "", "compositions", ""))
	if err != nil {
		return nil, kubeapi.Classify(err)
	}
	for _, it := range comps {
		n := kubeapi.Str(it, "metadata", "name")
		ref := root + "/composition/" + n
		typ := kubeapi.Str(it, "spec", "compositeTypeRef", "apiVersion") + "/" + kubeapi.Str(it, "spec", "compositeTypeRef", "kind")
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "crossplane.composition", Name: n, ProviderRef: ref,
			Attrs: map[string]any{"composite_type": typ, "mode": kubeapi.Str(it, "spec", "mode")}})
		rel(root, ref, "contains")
	}
	xs, err := xrds(ctx, k.c)
	if err != nil {
		return nil, kubeapi.Classify(err)
	}
	for _, x := range xs {
		ref := root + "/xrd/" + x.name
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "crossplane.xrd", Name: x.name, ProviderRef: ref,
			Attrs: map[string]any{"group": x.group, "kind": x.kind, "version": x.version, "scope": x.scope}, ObservedState: map[string]any{"established": x.offered}})
		rel(root, ref, "contains")
		if !x.offered || x.version == "" {
			continue
		}
		items, err := k.c.List(ctx, kubeapi.Path(x.group+"/"+x.version, "", x.plural, ""))
		if err != nil {
			o.NotRead("cannot list "+x.plural+": "+err.Error(), provider.Scope{Type: "crossplane.composite", Under: root + "/" + x.group + "/" + x.kind + "/"})
			continue
		}
		for _, it := range items {
			n, ns := kubeapi.Str(it, "metadata", "name"), kubeapi.Str(it, "metadata", "namespace")
			if ns != "" && !k.c.Cfg.Allows(ns) {
				continue
			}
			xref := root + "/" + x.group + "/" + x.kind + "/" + strings.Trim(ns+"/"+n, "/")
			var composed []string
			for _, r := range anyList(kubeapi.Field(it, "spec", "crossplane", "resourceRefs"), kubeapi.Field(it, "spec", "resourceRefs")) {
				m, _ := r.(map[string]any)
				composed = append(composed, fmt.Sprintf("%v/%v", m["kind"], m["name"]))
			}
			o.Entities = append(o.Entities, provider.EntityObservation{Type: "crossplane.composite", Name: n, ProviderRef: xref,
				Attrs:         map[string]any{"kind": x.kind, "namespace": ns, "composed_resources": composed},
				ObservedState: map[string]any{"ready": cond(it, "Ready"), "synced": cond(it, "Synced")}})
			rel(ref, xref, "instance")
		}
	}
	return o, nil
}

func anyList(vs ...any) []any {
	for _, v := range vs {
		if l, ok := v.([]any); ok {
			return l
		}
	}
	return nil
}
