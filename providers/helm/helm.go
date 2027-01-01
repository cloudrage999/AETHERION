// Package helm is the first-party Helm provider. It uses the Helm SDK against a Kubernetes API
// server and installs charts only from one configured OCI registry, pinned to an exact version
// (and optionally a digest). Plans render the chart against the cluster (server-side dry run)
// and list exactly which resources are added, changed and removed; releases are discovered with
// their revision history; rollback and uninstall are planned from the stored release manifests.
package helm

import (
	"net/http"

	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/aetherion/aetherion/pkg/provider/netguard"
	"io"
	"k8s.io/client-go/rest"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
	"helm.sh/helm/v3/pkg/action"
	"helm.sh/helm/v3/pkg/chart"
	"helm.sh/helm/v3/pkg/chart/loader"
	"helm.sh/helm/v3/pkg/registry"
	"helm.sh/helm/v3/pkg/release"
	"helm.sh/helm/v3/pkg/releaseutil"
	"helm.sh/helm/v3/pkg/storage/driver"
	"k8s.io/cli-runtime/pkg/genericclioptions"

	"github.com/aetherion/aetherion/pkg/provider"
)

// Name is the provider identifier.
const Name = "helm"

// Provider implements provider.Provider with the Helm SDK.
type Provider struct{}

// New returns a provider.
func New() *Provider { return &Provider{} }

var (
	nameRe    = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,51}[a-z0-9])?$`)
	chartRe   = regexp.MustCompile(`^[a-z0-9]([-a-z0-9._/]{0,100}[a-z0-9])?$`)
	versionRe = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)
	digestRe  = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	regRe     = regexp.MustCompile(`^[a-zA-Z0-9.-]+(:[0-9]{1,5})?(/[a-z0-9._-]+)*$`)
)

// clusterScoped kinds are refused unless the connection allows cluster-scoped changes.
var clusterScoped = map[string]bool{"Namespace": true, "ClusterRole": true, "ClusterRoleBinding": true, "CustomResourceDefinition": true,
	"PersistentVolume": true, "StorageClass": true, "PriorityClass": true, "ValidatingWebhookConfiguration": true,
	"MutatingWebhookConfiguration": true, "APIService": true, "IngressClass": true, "RuntimeClass": true}

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	rel := []provider.ParamSpec{{Name: "release", Type: "string", Required: true}, {Name: "namespace", Type: "string", Required: true}}
	return provider.Capabilities{
		Name: Name, DisplayName: "Helm", Category: "compute", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"Helm SDK 3.22 on k3s 1.31"}, Discover: provider.Supported,
		Config: []provider.ParamSpec{
			{Name: "server", Type: "string", Required: true, Description: "Kubernetes API server URL"},
			{Name: "ca_cert", Type: "string", Description: "PEM CA bundle of the API server"},
			{Name: "tls_server_name", Type: "string"},
			{Name: "namespaces", Type: "string_list", Description: "Namespaces releases may live in and render into"},
			{Name: "allow_cluster_scoped", Type: "bool", Default: false},
			{Name: "registry", Type: "string", Required: true, Description: "OCI registry and path charts come from, e.g. registry.example/charts"},
			{Name: "registry_plain_http", Type: "bool", Default: false},
		},
		SecretHint: "Kubernetes service-account bearer token.",
		Operations: []provider.OperationSpec{
			{Name: "helm.upgrade", Title: "Install or upgrade a release", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "Installs or upgrades a release from a chart in the configured OCI registry at an exact version (optionally pinned to a digest). The plan renders it server-side and lists added, changed and removed resources; apply waits for readiness and rolls back automatically on failure.",
				Rollback:    "helm.rollback to the previous revision shown in the plan",
				Undo:        []provider.Undo{{Operation: "helm.rollback", Params: map[string]any{"release": "$param:release", "namespace": "$param:namespace", "revision": "$fact:current_revision"}, When: map[string]any{"$fact:current_status": "deployed"}}, {Operation: "helm.uninstall", Params: map[string]any{"release": "$param:release", "namespace": "$param:namespace"}, When: map[string]any{"$fact:current_revision": nil}}},
				Params: append(rel, provider.ParamSpec{Name: "chart", Type: "string", Required: true}, provider.ParamSpec{Name: "version", Type: "string", Required: true},
					provider.ParamSpec{Name: "digest", Type: "string"}, provider.ParamSpec{Name: "values", Type: "object"}, provider.ParamSpec{Name: "timeout_seconds", Type: "int", Default: 300})},
			{Name: "helm.rollback", Title: "Roll back a release", Support: provider.Supported, BaseRisk: "medium", PlanExact: true,
				Description: "Rolls a release back to an earlier revision; the plan lists the resource differences between the current and target manifests.",
				Rollback:    "helm.rollback to the revision that was current",
				Undo:        provider.UndoBy("helm.rollback", "release", "namespace", "revision=$fact:from_revision"), Params: append(rel, provider.ParamSpec{Name: "revision", Type: "int", Required: true})},
			{Name: "helm.uninstall", Title: "Uninstall a release", Support: provider.Supported, BaseRisk: "high", Destructive: true, PlanExact: true,
				Description: "Uninstalls a release; the plan lists every resource that will be deleted. Release history is kept.",
				Rollback:    "reinstall with helm.upgrade (data in deleted resources is lost)", Params: rel},
		},
		Limitations: []string{"Charts only from the one configured OCI registry; classic HTTP chart repositories are not used.",
			"Registry access is anonymous.", "Hooks run as Helm runs them; the plan lists them but cannot predict their effects.",
			"Charts that render cluster-scoped resources need allow_cluster_scoped."},
		CatalogIDs: []string{"CAP-INT-021"},
	}
}

type config struct {
	server, ca, tlsName, registry string
	namespaces                    []string
	clusterScoped, plainHTTP      bool
}

func parseConfig(m map[string]any) (config, error) {
	c := config{server: strings.TrimRight(provider.StringParam(m, "server"), "/"), ca: provider.StringParam(m, "ca_cert"),
		tlsName: provider.StringParam(m, "tls_server_name"), registry: strings.TrimRight(provider.StringParam(m, "registry"), "/"),
		namespaces: provider.StringListParam(m, "namespaces"), clusterScoped: provider.BoolParam(m, "allow_cluster_scoped", false),
		plainHTTP: provider.BoolParam(m, "registry_plain_http", false)}
	if !strings.HasPrefix(c.server, "https://") {
		return c, provider.Business("server must be an https URL")
	}
	if c.ca != "" && !strings.Contains(c.ca, "BEGIN CERTIFICATE") {
		return c, provider.Business("ca_cert must be PEM")
	}
	c.registry = strings.TrimPrefix(c.registry, "oci://")
	if !regRe.MatchString(c.registry) {
		return c, provider.Business("registry must be host[:port]/path")
	}
	return c, nil
}

// ValidateConfig checks configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := parseConfig(m)
	return err
}

func (c config) allowed(ns string) bool {
	if len(c.namespaces) == 0 {
		return true
	}
	for _, n := range c.namespaces {
		if n == ns {
			return true
		}
	}
	return false
}

type session struct {
	cfg     config
	action  *action.Configuration
	reg     *registry.Client
	cleanup func()
}

// open builds a Helm action configuration for one namespace. The CA is written to a private
// temporary file only for the duration of the call.
func open(cn provider.Connection, namespace string) (*session, error) {
	cfg, err := parseConfig(cn.Config)
	if err != nil {
		return nil, err
	}
	if cn.Secret == "" {
		return nil, provider.WithCode(provider.Permanent("a service-account token is required", nil), provider.CodeAuth)
	}
	dir, err := os.MkdirTemp("", "aetherion-helm-")
	if err != nil {
		return nil, provider.Transient("cannot create scratch directory", err)
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	flags := genericclioptions.NewConfigFlags(false)
	flags.WithWrapConfigFn(func(c *rest.Config) *rest.Config { c.Dial = netguard.DialContext; return c })
	server, token, ns := cfg.server, cn.Secret, namespace
	flags.APIServer, flags.BearerToken, flags.Namespace = &server, &token, &ns
	empty := dir + "/kubeconfig"
	_ = os.WriteFile(empty, []byte("apiVersion: v1\nkind: Config\n"), 0o600)
	flags.KubeConfig = &empty
	if cfg.ca != "" {
		caFile := dir + "/ca.pem"
		if err := os.WriteFile(caFile, []byte(cfg.ca), 0o600); err != nil {
			cleanup()
			return nil, provider.Transient("cannot write CA", err)
		}
		flags.CAFile = &caFile
	}
	if cfg.tlsName != "" {
		flags.TLSServerName = &cfg.tlsName
	}
	ac := new(action.Configuration)
	if err := ac.Init(flags, namespace, "secret", func(string, ...any) {}); err != nil {
		cleanup()
		return nil, provider.Transient("cannot initialise Helm", err)
	}
	opts := []registry.ClientOption{registry.ClientOptWriter(io.Discard), registry.ClientOptCredentialsFile(dir + "/registry.json"),
		registry.ClientOptHTTPClient(&http.Client{Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, DialContext: netguard.DialContext}})}
	if cfg.plainHTTP {
		opts = append(opts, registry.ClientOptPlainHTTP())
	}
	rc, err := registry.NewClient(opts...)
	if err != nil {
		cleanup()
		return nil, provider.Transient("cannot create registry client", err)
	}
	ac.RegistryClient = rc
	return &session{cfg: cfg, action: ac, reg: rc, cleanup: cleanup}, nil
}

// Health lists releases (needs list on secrets in the namespace).
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	cfg, err := parseConfig(cn.Config)
	if err != nil {
		return err
	}
	ns := "default"
	if len(cfg.namespaces) > 0 {
		ns = cfg.namespaces[0]
	}
	s, err := open(cn, ns)
	if err != nil {
		return err
	}
	defer s.cleanup()
	if err := s.action.KubeClient.IsReachable(); err != nil {
		return classify(err)
	}
	return nil
}

func classify(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "Unauthorized") || strings.Contains(msg, "forbidden"):
		return provider.WithCode(provider.Permanent("the cluster refused the credentials", err), provider.CodeAuth)
	case strings.Contains(msg, "connection refused") || strings.Contains(msg, "i/o timeout") || strings.Contains(msg, "no such host"):
		return provider.WithCode(provider.Transient("cluster unreachable", err), provider.CodeUnavailable)
	}
	return provider.Business("helm: %s", msg)
}

// Discover lists releases in the allowed namespaces with their history.
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	cfg, err := parseConfig(cn.Config)
	if err != nil {
		return nil, err
	}
	s, err := open(cn, "")
	if err != nil {
		return nil, err
	}
	defer s.cleanup()
	l := action.NewList(s.action)
	l.All, l.AllNamespaces, l.StateMask = true, len(cfg.namespaces) == 0, action.ListAll
	var rels []*release.Release
	if len(cfg.namespaces) == 0 {
		if rels, err = l.Run(); err != nil {
			return nil, classify(err)
		}
	} else {
		for _, ns := range cfg.namespaces {
			sn, err := open(cn, ns)
			if err != nil {
				return nil, err
			}
			ln := action.NewList(sn.action)
			ln.All, ln.StateMask = true, action.ListAll
			rs, err := ln.Run()
			sn.cleanup()
			if err != nil {
				return nil, classify(err)
			}
			rels = append(rels, rs...)
		}
	}
	root := "helm://" + strings.TrimPrefix(cfg.server, "https://")
	o := &provider.Observation{ObservedAt: time.Now().UTC()}
	for _, r := range rels {
		ref := fmt.Sprintf("%s/%s/%s", root, r.Namespace, r.Name)
		attrs := map[string]any{"namespace": r.Namespace}
		state := map[string]any{"revision": r.Version}
		if r.Info != nil {
			state["status"], state["updated"] = r.Info.Status.String(), r.Info.LastDeployed.Time.UTC()
		}
		if r.Chart != nil && r.Chart.Metadata != nil {
			attrs["chart"], attrs["chart_version"], attrs["app_version"] = r.Chart.Metadata.Name, r.Chart.Metadata.Version, r.Chart.Metadata.AppVersion
		}
		res := resources(r.Manifest)
		attrs["resources"] = len(res)
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "helm.release", Name: r.Namespace + "/" + r.Name, ProviderRef: ref, Attrs: attrs, ObservedState: state})
		for _, k := range sortedKeys(res) {
			if kind, name := splitKey(k); kind == "Deployment" || kind == "StatefulSet" || kind == "DaemonSet" || kind == "Service" {
				o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: ref, DstRef: "k8s:" + strings.ToLower(kind) + "/" + r.Namespace + "/" + name,
					Type: "manages", Method: provider.MethodObservedConfig, Confidence: 1})
			}
		}
	}
	return o, nil
}

// resources maps "Kind/namespace/name" to a hash of the rendered object.
func resources(manifest string) map[string]string {
	out := map[string]string{}
	for _, doc := range releaseutil.SplitManifests(manifest) {
		var m struct {
			Kind     string `yaml:"kind"`
			Metadata struct {
				Name      string `yaml:"name"`
				Namespace string `yaml:"namespace"`
			} `yaml:"metadata"`
		}
		if yaml.Unmarshal([]byte(doc), &m) != nil || m.Kind == "" {
			continue
		}
		h := sha256.Sum256([]byte(strings.TrimSpace(doc)))
		out[m.Kind+"/"+m.Metadata.Namespace+"/"+m.Metadata.Name] = hex.EncodeToString(h[:8])
	}
	return out
}

func splitKey(k string) (kind, name string) {
	p := strings.SplitN(k, "/", 3)
	return p[0], p[2]
}

func sortedKeys(m map[string]string) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// diff lists planned changes from one manifest to another.
func diff(ref, from, to string) []provider.PlannedChange {
	a, b := resources(from), resources(to)
	var out []provider.PlannedChange
	for _, k := range sortedKeys(b) {
		switch h, ok := a[k]; {
		case !ok:
			out = append(out, provider.PlannedChange{Action: "create", Type: "helm.resource", ProviderRef: ref + "/" + k})
		case h != b[k]:
			out = append(out, provider.PlannedChange{Action: "update", Type: "helm.resource", ProviderRef: ref + "/" + k})
		}
	}
	for _, k := range sortedKeys(a) {
		if _, ok := b[k]; !ok {
			out = append(out, provider.PlannedChange{Action: "delete", Type: "helm.resource", ProviderRef: ref + "/" + k})
		}
	}
	return out
}

type target struct {
	release, namespace string
}

func parseTarget(c config, params map[string]any) (target, error) {
	t := target{provider.StringParam(params, "release"), provider.StringParam(params, "namespace")}
	if !nameRe.MatchString(t.release) || !nameRe.MatchString(t.namespace) {
		return t, provider.Business("release and namespace must be DNS labels")
	}
	if !c.allowed(t.namespace) {
		return t, provider.Business("namespace %q is not allowed for this connection", t.namespace)
	}
	return t, nil
}

// checkScope refuses rendered resources outside the connection's namespaces.
func checkScope(c config, ns, manifest string) error {
	for k := range resources(manifest) {
		parts := strings.SplitN(k, "/", 3)
		if clusterScoped[parts[0]] && !c.clusterScoped {
			return provider.Business("the chart renders cluster-scoped %s %s; the connection does not allow cluster-scoped changes", parts[0], parts[2])
		}
		if parts[1] != "" && parts[1] != ns && !c.allowed(parts[1]) {
			return provider.Business("the chart renders %s into namespace %q, which is not allowed", k, parts[1])
		}
	}
	return nil
}

// pull fetches the chart from the configured registry and checks the pinned digest.
func (s *session) pull(params map[string]any) (*chart.Chart, string, error) {
	name, version, digest := provider.StringParam(params, "chart"), provider.StringParam(params, "version"), provider.StringParam(params, "digest")
	if !chartRe.MatchString(name) || strings.Contains(name, "..") {
		return nil, "", provider.Business("chart must be a chart name in the configured registry")
	}
	if !versionRe.MatchString(version) {
		return nil, "", provider.Business("version must be an exact semantic version (ranges are refused)")
	}
	if digest != "" && !digestRe.MatchString(digest) {
		return nil, "", provider.Business("digest must be sha256:<64 hex>")
	}
	ref := s.cfg.registry + "/" + name + ":" + version
	res, err := s.reg.Pull(ref, registry.PullOptWithChart(true))
	if err != nil {
		if strings.Contains(err.Error(), "not found") {
			return nil, "", provider.WithCode(provider.Business("chart %s not found", ref), provider.CodeNotFound)
		}
		return nil, "", provider.WithCode(provider.Transient("registry: "+err.Error(), err), provider.CodeUnavailable)
	}
	if digest != "" && res.Manifest.Digest != digest {
		return nil, "", provider.WithCode(provider.Business("chart %s has digest %s, expected %s", ref, res.Manifest.Digest, digest), provider.CodeConflict)
	}
	ch, err := loader.LoadArchive(bytes.NewReader(res.Chart.Data))
	if err != nil {
		return nil, "", provider.Business("chart archive is invalid: %v", err)
	}
	return ch, res.Manifest.Digest, nil
}

func current(s *session, name string) (*release.Release, error) {
	r, err := s.action.Releases.Last(name)
	if errors.Is(err, driver.ErrReleaseNotFound) {
		return nil, nil
	}
	return r, err
}

func values(params map[string]any) map[string]any {
	v, _ := params["values"].(map[string]any)
	if v == nil {
		v = map[string]any{}
	}
	return v
}

// render runs a server-side dry run of install or upgrade.
func render(s *session, t target, ch *chart.Chart, vals map[string]any, cur *release.Release) (*release.Release, error) {
	if cur == nil || cur.Info.Status == release.StatusUninstalled {
		in := action.NewInstall(s.action)
		in.ReleaseName, in.Namespace, in.DryRun, in.DryRunOption, in.Replace = t.release, t.namespace, true, "server", cur != nil
		return in.Run(ch, vals)
	}
	up := action.NewUpgrade(s.action)
	up.Namespace, up.DryRun, up.DryRunOption = t.namespace, true, "server"
	return up.Run(t.release, ch, vals)
}

// Plan renders the change.
func (p *Provider) Plan(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	cfg, err := parseConfig(cn.Config)
	if err != nil {
		return nil, err
	}
	t, err := parseTarget(cfg, r.Params)
	if err != nil {
		return nil, err
	}
	s, err := open(cn, t.namespace)
	if err != nil {
		return nil, err
	}
	defer s.cleanup()
	ref := "helm:" + t.namespace + "/" + t.release
	cur, err := current(s, t.release)
	if err != nil {
		return nil, classify(err)
	}
	switch r.Operation {
	case "helm.upgrade":
		ch, digest, err := s.pull(r.Params)
		if err != nil {
			return nil, err
		}
		next, err := render(s, t, ch, values(r.Params), cur)
		if err != nil {
			return nil, classify(err)
		}
		if err := checkScope(cfg, t.namespace, next.Manifest); err != nil {
			return nil, err
		}
		pl := &provider.Plan{Exact: true, TargetRef: ref, Facts: map[string]any{"chart": ch.Metadata.Name, "version": ch.Metadata.Version, "digest": digest, "hooks": len(next.Hooks)}}
		from := ""
		if cur != nil && cur.Info.Status != release.StatusUninstalled {
			from = cur.Manifest
			pl.Facts["current_revision"], pl.Facts["current_version"] = cur.Version, cur.Chart.Metadata.Version
			pl.Facts["current_status"] = cur.Info.Status.String()
		}
		pl.Changes = diff(ref, from, next.Manifest)
		sameChart := cur != nil && cur.Info.Status == release.StatusDeployed && cur.Chart.Metadata.Version == ch.Metadata.Version
		if len(pl.Changes) == 0 && sameChart && equalValues(cur.Config, values(r.Params)) {
			pl.Noop = true
			pl.Changes = []provider.PlannedChange{{Action: "noop", Type: "helm.release", ProviderRef: ref}}
			return pl, nil
		}
		pl.Changes = append([]provider.PlannedChange{{Action: map[bool]string{true: "update", false: "create"}[from != ""], Type: "helm.release", ProviderRef: ref,
			Detail: fmt.Sprintf("%s %s", ch.Metadata.Name, ch.Metadata.Version)}}, pl.Changes...)
		if len(next.Hooks) > 0 {
			pl.Warnings = append(pl.Warnings, fmt.Sprintf("the chart runs %d hook(s); their effects are not part of this plan", len(next.Hooks)))
		}
		for _, c := range pl.Changes {
			if c.Action == "delete" {
				pl.Warnings = append(pl.Warnings, "the upgrade deletes resources")
				break
			}
		}
		return pl, nil
	case "helm.rollback":
		if cur == nil {
			return nil, provider.WithCode(provider.Business("release %s does not exist", ref), provider.CodeNotFound)
		}
		rev := provider.IntParam(r.Params, "revision", 0)
		to, err := s.action.Releases.Get(t.release, rev)
		if err != nil || rev <= 0 {
			return nil, provider.WithCode(provider.Business("revision %d of %s does not exist", rev, ref), provider.CodeNotFound)
		}
		if err := checkScope(cfg, t.namespace, to.Manifest); err != nil {
			return nil, err
		}
		pl := &provider.Plan{Exact: true, TargetRef: ref, Facts: map[string]any{"from_revision": cur.Version, "to_revision": rev,
			"from_version": cur.Chart.Metadata.Version, "to_version": to.Chart.Metadata.Version}}
		pl.Changes = append([]provider.PlannedChange{{Action: "update", Type: "helm.release", ProviderRef: ref, Detail: fmt.Sprintf("revision %d -> %d", cur.Version, rev)}},
			diff(ref, cur.Manifest, to.Manifest)...)
		return pl, nil
	case "helm.uninstall":
		if cur == nil || cur.Info.Status == release.StatusUninstalled {
			return &provider.Plan{Exact: true, Noop: true, TargetRef: ref, Changes: []provider.PlannedChange{{Action: "noop", Type: "helm.release", ProviderRef: ref}}}, nil
		}
		pl := &provider.Plan{Exact: true, TargetRef: ref, Facts: map[string]any{"revision": cur.Version, "version": cur.Chart.Metadata.Version}}
		pl.Changes = append([]provider.PlannedChange{{Action: "delete", Type: "helm.release", ProviderRef: ref}}, diff(ref, cur.Manifest, "")...)
		return pl, nil
	}
	return nil, provider.Business("unknown operation %q", r.Operation)
}

func equalValues(a, b map[string]any) bool {
	ja, _ := yaml.Marshal(a)
	jb, _ := yaml.Marshal(b)
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	return bytes.Equal(ja, jb)
}

// Apply performs the change with Helm, waiting for readiness.
func (p *Provider) Apply(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	pl, err := p.Plan(ctx, cn, r)
	if err != nil {
		return nil, err
	}
	if pl.Noop {
		return &provider.ApplyResult{Applied: false, Output: []string{"release already at the requested chart and values"}}, nil
	}
	cfg, _ := parseConfig(cn.Config)
	t, _ := parseTarget(cfg, r.Params)
	s, err := open(cn, t.namespace)
	if err != nil {
		return nil, err
	}
	defer s.cleanup()
	timeout := time.Duration(provider.IntParam(r.Params, "timeout_seconds", 300)) * time.Second
	if timeout <= 0 || timeout > time.Hour {
		timeout = 5 * time.Minute
	}
	switch r.Operation {
	case "helm.upgrade":
		ch, digest, err := s.pull(r.Params)
		if err != nil {
			return nil, err
		}
		if pl.Facts["digest"] != digest {
			return nil, provider.WithCode(provider.Business("the chart changed in the registry between plan and apply"), provider.CodeConflict)
		}
		cur, err := current(s, t.release)
		if err != nil {
			return nil, classify(err)
		}
		var rel *release.Release
		if cur == nil || cur.Info.Status == release.StatusUninstalled {
			in := action.NewInstall(s.action)
			in.ReleaseName, in.Namespace, in.Wait, in.Atomic, in.Timeout, in.Replace = t.release, t.namespace, true, true, timeout, cur != nil
			rel, err = in.RunWithContext(ctx, ch, values(r.Params))
		} else {
			up := action.NewUpgrade(s.action)
			up.Namespace, up.Wait, up.Atomic, up.Timeout, up.MaxHistory = t.namespace, true, true, timeout, 20
			rel, err = up.RunWithContext(ctx, t.release, ch, values(r.Params))
		}
		if err != nil {
			return nil, classify(err)
		}
		return &provider.ApplyResult{Applied: true, Output: []string{fmt.Sprintf("%s revision %d: %s %s (%s)", ref(t), rel.Version, ch.Metadata.Name, ch.Metadata.Version, rel.Info.Status)}}, nil
	case "helm.rollback":
		rb := action.NewRollback(s.action)
		rb.Version, rb.Wait, rb.Timeout, rb.MaxHistory = provider.IntParam(r.Params, "revision", 0), true, timeout, 20
		if err := rb.Run(t.release); err != nil {
			return nil, classify(err)
		}
		return &provider.ApplyResult{Applied: true, Output: []string{fmt.Sprintf("%s rolled back to revision %d", ref(t), rb.Version)}}, nil
	case "helm.uninstall":
		un := action.NewUninstall(s.action)
		un.KeepHistory, un.Wait, un.Timeout = true, true, timeout
		if _, err := un.Run(t.release); err != nil {
			return nil, classify(err)
		}
		return &provider.ApplyResult{Applied: true, Output: []string{ref(t) + " uninstalled (history kept)"}}, nil
	}
	return nil, provider.Business("unknown operation %q", r.Operation)
}

func ref(t target) string { return t.namespace + "/" + t.release }

// Verify reads the release back.
func (p *Provider) Verify(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	cfg, err := parseConfig(cn.Config)
	if err != nil {
		return nil, err
	}
	t, err := parseTarget(cfg, r.Params)
	if err != nil {
		return nil, err
	}
	s, err := open(cn, t.namespace)
	if err != nil {
		return nil, err
	}
	defer s.cleanup()
	cur, err := current(s, t.release)
	if err != nil {
		return nil, classify(err)
	}
	var checks []provider.Check
	status := "absent"
	if cur != nil {
		status = cur.Info.Status.String()
	}
	switch r.Operation {
	case "helm.upgrade":
		want := strings.TrimPrefix(provider.StringParam(r.Params, "version"), "v")
		got := ""
		if cur != nil {
			got = strings.TrimPrefix(cur.Chart.Metadata.Version, "v")
		}
		checks = append(checks, provider.Check{Name: "release is deployed", Passed: status == release.StatusDeployed.String(), Detail: status},
			provider.Check{Name: "chart version matches", Passed: got == want, Detail: got})
		if cur != nil {
			missing, err := missingResources(s, cur)
			checks = append(checks, provider.Check{Name: "every rendered resource exists", Passed: err == nil && len(missing) == 0, Detail: strings.Join(missing, ", ") + errText(err)})
		}
	case "helm.rollback":
		ok := false
		if cur != nil {
			if to, err := s.action.Releases.Get(t.release, provider.IntParam(r.Params, "revision", 0)); err == nil {
				ok = cur.Chart.Metadata.Version == to.Chart.Metadata.Version && cur.Manifest == to.Manifest
			}
		}
		checks = append(checks, provider.Check{Name: "release is deployed", Passed: status == release.StatusDeployed.String(), Detail: status},
			provider.Check{Name: "current manifest equals the target revision", Passed: ok})
	case "helm.uninstall":
		checks = append(checks, provider.Check{Name: "release is uninstalled", Passed: cur == nil || cur.Info.Status == release.StatusUninstalled, Detail: status})
	default:
		return nil, provider.Business("unknown operation %q", r.Operation)
	}
	out := provider.Verified
	for _, c := range checks {
		if !c.Passed {
			out = provider.VerifyFailed
		}
	}
	return &provider.VerifyResult{Outcome: out, Checks: checks}, nil
}

// missingResources reads every resource of the release from the cluster.
func missingResources(s *session, r *release.Release) ([]string, error) {
	list, err := s.action.KubeClient.Build(bytes.NewBufferString(r.Manifest), false)
	if err != nil {
		return nil, err
	}
	var missing []string
	for _, info := range list {
		if err := info.Get(); err != nil {
			missing = append(missing, info.Mapping.GroupVersionKind.Kind+"/"+info.Name)
		}
	}
	return missing, nil
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return " " + err.Error()
}
