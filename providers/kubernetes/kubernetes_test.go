package kubernetes

import (
	"context"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
)

func TestParseManifest(t *testing.T) {
	cfg := config{namespaces: []string{"shop"}}
	_, _, _, err := parseManifest("apiVersion: v1\nkind: Secret\nmetadata: {name: x}\n", "shop", cfg)
	if err == nil || !strings.Contains(err.Error(), "secret store") {
		t.Fatalf("secrets must be refused: %v", err)
	}
	if _, _, _, err := parseManifest("apiVersion: v1\nkind: ConfigMap\nmetadata: {name: x, namespace: other}\n", "", cfg); err == nil {
		t.Fatal("namespace outside the allowlist must be refused")
	}
	if _, _, _, err := parseManifest("apiVersion: v1\nkind: Namespace\nmetadata: {name: shop}\n", "", cfg); err == nil {
		t.Fatal("cluster-scoped objects need allow_cluster_scoped")
	}
	if _, _, _, err := parseManifest("apiVersion: example.com/v1\nkind: Widget\nmetadata: {name: x}\n", "shop", cfg); err == nil {
		t.Fatal("unknown kinds must be refused")
	}
	src := `apiVersion: apps/v1
kind: Deployment
metadata: {name: web}
spec:
  template:
    spec:
      hostNetwork: true
      containers: [{name: web, image: nginx}]
---
apiVersion: v1
kind: Namespace
metadata: {name: shop}
`
	objs, warnings, risk, err := parseManifest(src, "shop", config{namespaces: []string{"shop"}, cluster: true})
	if err != nil {
		t.Fatal(err)
	}
	if objs[0].kind.Kind != "Namespace" || objs[1].ns != "shop" {
		t.Fatalf("namespaces first, default namespace applied: %+v", objs)
	}
	if risk != "high" || len(warnings) != 2 {
		t.Fatalf("hostNetwork and an unpinned image raise risk: %s %v", risk, warnings)
	}
	if _, err := parseConfig(map[string]any{"server": "http://x"}); err == nil {
		t.Fatal("plain http must be refused")
	}
	if _, err := parseConfig(map[string]any{"server": "https://x:6443", "insecure_skip_tls_verify": true}); err == nil {
		t.Fatal("skipping TLS verification must be refused")
	}
}

// liveConn connects to a real cluster: AETHER_TEST_K8S_SERVER, _TOKEN and _CA (PEM file).
func liveConn(t *testing.T, cfg map[string]any) provider.Connection {
	srv := os.Getenv("AETHER_TEST_K8S_SERVER")
	if srv == "" {
		t.Skip("AETHER_TEST_K8S_SERVER not set (run scripts/k3s-test-cluster.sh)")
	}
	tok, err := os.ReadFile(os.Getenv("AETHER_TEST_K8S_TOKEN"))
	if err != nil {
		t.Fatal(err)
	}
	ca, err := os.ReadFile(os.Getenv("AETHER_TEST_K8S_CA"))
	if err != nil {
		t.Fatal(err)
	}
	cfg["server"], cfg["ca_cert"] = srv, string(ca)
	return provider.Connection{ID: "k3s", Config: cfg, Secret: string(tok)}
}

func TestLiveCluster(t *testing.T) {
	ns := "aeth-live-" + time.Now().UTC().Format("150405")
	conn := liveConn(t, map[string]any{"namespaces": []any{ns}, "allow_cluster_scoped": true})
	p := New()
	p.PollInterval = 500 * time.Millisecond
	ctx := context.Background()
	if err := p.Health(ctx, conn); err != nil {
		t.Fatalf("health: %v", err)
	}
	bad := conn
	bad.Secret = "not-a-token"
	if err := p.Health(ctx, bad); provider.Normalize(err).Code != provider.CodeAuth {
		t.Fatalf("a bad token must be an auth failure: %v", err)
	}

	run := func(op string, params map[string]any, want string) (*provider.Plan, *provider.VerifyResult) {
		t.Helper()
		r := provider.ChangeRequest{Operation: op, Params: params}
		pl, err := p.Plan(ctx, conn, r)
		if err != nil {
			t.Fatalf("%s plan: %v", op, err)
		}
		if _, err := p.Apply(ctx, conn, r); err != nil {
			t.Fatalf("%s apply: %v", op, err)
		}
		vr, err := p.Verify(ctx, conn, r)
		if err != nil {
			t.Fatalf("%s verify: %v", op, err)
		}
		if vr.Outcome != want {
			t.Fatalf("%s: outcome %s, want %s: %+v", op, vr.Outcome, want, vr.Checks)
		}
		return pl, vr
	}
	manifest := func(data string, replicas int, image string) string {
		return `apiVersion: v1
kind: Namespace
metadata: {name: ` + ns + `}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: web-config, labels: {app: web}}
data: {greeting: "` + data + `"}
---
apiVersion: v1
kind: Service
metadata: {name: web}
spec:
  selector: {app: web}
  ports: [{port: 80, targetPort: 8080}]
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: web}
spec:
  replicas: ` + strconv.Itoa(replicas) + `
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web}}
    spec:
      containers: [{name: web, image: "` + image + `"}]
      volumes: [{name: cfg, configMap: {name: web-config}}]
`
	}
	defer func() {
		_, _ = p.Apply(ctx, conn, provider.ChangeRequest{Operation: "kubernetes.delete", Params: map[string]any{"kind": "Namespace", "name": ns}})
	}()

	// Create: planned as creates (the namespace is new, so not dry-run), applied, verified.
	pl, _ := run("kubernetes.apply", map[string]any{"namespace": ns, "manifest": manifest("hello", 0, "registry.invalid/web:1.0"), "wait_seconds": 20}, provider.Verified)
	if pl.Noop || len(pl.Changes) != 4 || pl.Changes[1].Action != "create" || pl.Exact {
		t.Fatalf("create plan: %+v", pl)
	}
	// Re-plan: nothing to do, exactly.
	r := provider.ChangeRequest{Operation: "kubernetes.apply", Params: map[string]any{"namespace": ns, "manifest": manifest("hello", 0, "registry.invalid/web:1.0")}}
	if pl, err := p.Plan(ctx, conn, r); err != nil || !pl.Noop || !pl.Exact {
		t.Fatalf("re-plan must be an exact noop: %+v %v", pl, err)
	}
	// Update one value: the dry run names the changed path and records the previous object.
	pl, _ = run("kubernetes.apply", map[string]any{"namespace": ns, "manifest": manifest("hi", 0, "registry.invalid/web:1.0")}, provider.Verified)
	var upd []string
	for _, c := range pl.Changes {
		if c.Action == "update" {
			upd = append(upd, c.Detail)
		}
	}
	if len(upd) != 1 || !strings.Contains(upd[0], "data.greeting") || pl.Facts["previous"] == nil {
		t.Fatalf("update plan: %+v", pl.Changes)
	}
	// A rollout that cannot become ready (the image does not exist) is partially applied.
	run("kubernetes.apply", map[string]any{"namespace": ns, "manifest": manifest("hi", 1, "registry.invalid/web:1.0"), "wait_seconds": 3}, provider.PartiallyApplied)
	// Scale back to zero: verified.
	pl, _ = run("kubernetes.scale", map[string]any{"kind": "Deployment", "namespace": ns, "name": "web", "replicas": 0, "wait_seconds": 30}, provider.Verified)
	if pl.Facts["current_replicas"] != 1 {
		t.Fatalf("scale plan: %+v", pl.Facts)
	}

	// GitOps: when the Argo CD Application CRD exists, applications are discovered with
	// their sync and health status (the CRD here is a minimal stand-in for Argo CD's).
	c, _ := newClient(conn)
	crd := []byte(`{"apiVersion":"apiextensions.k8s.io/v1","kind":"CustomResourceDefinition","metadata":{"name":"applications.argoproj.io"},
	 "spec":{"group":"argoproj.io","scope":"Namespaced","names":{"plural":"applications","singular":"application","kind":"Application"},
	 "versions":[{"name":"v1alpha1","served":true,"storage":true,"subresources":{"status":{}},
	  "schema":{"openAPIV3Schema":{"type":"object","x-kubernetes-preserve-unknown-fields":true}}}]}}`)
	if _, err := c.do(ctx, "PATCH", "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/applications.argoproj.io?fieldManager=test&force=true", crd, "application/apply-patch+yaml"); err != nil {
		t.Fatalf("crd: %v", err)
	}
	app := []byte(`{"apiVersion":"argoproj.io/v1alpha1","kind":"Application","metadata":{"name":"shop","namespace":"` + ns + `"},
	 "spec":{"source":{"repoURL":"https://git.example/shop.git","path":"deploy","targetRevision":"main"},"destination":{"namespace":"` + ns + `"}}}`)
	appPath := "/apis/argoproj.io/v1alpha1/namespaces/" + ns + "/applications/shop"
	for i := 0; ; i++ { // the new CRD takes a moment to be served
		_, err := c.do(ctx, "PATCH", appPath+"?fieldManager=test", app, "application/apply-patch+yaml")
		if err == nil {
			break
		}
		if i > 30 {
			t.Fatalf("application: %v", err)
		}
		time.Sleep(time.Second)
	}
	status := []byte(`{"status":{"sync":{"status":"Synced","revision":"abc123"},"health":{"status":"Healthy"}}}`)
	if _, err := c.do(ctx, "PATCH", appPath+"/status", status, "application/merge-patch+json"); err != nil {
		t.Fatalf("status: %v", err)
	}
	// Flux: a Kustomization with a Ready condition.
	fcrd := []byte(`{"apiVersion":"apiextensions.k8s.io/v1","kind":"CustomResourceDefinition","metadata":{"name":"kustomizations.kustomize.toolkit.fluxcd.io"},
	 "spec":{"group":"kustomize.toolkit.fluxcd.io","scope":"Namespaced","names":{"plural":"kustomizations","singular":"kustomization","kind":"Kustomization"},
	 "versions":[{"name":"v1","served":true,"storage":true,"subresources":{"status":{}},
	  "schema":{"openAPIV3Schema":{"type":"object","x-kubernetes-preserve-unknown-fields":true}}}]}}`)
	if _, err := c.do(ctx, "PATCH", "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/kustomizations.kustomize.toolkit.fluxcd.io?fieldManager=test&force=true", fcrd, "application/apply-patch+yaml"); err != nil {
		t.Fatalf("flux crd: %v", err)
	}
	ks := []byte(`{"apiVersion":"kustomize.toolkit.fluxcd.io/v1","kind":"Kustomization","metadata":{"name":"infra","namespace":"` + ns + `"},
	 "spec":{"sourceRef":{"kind":"GitRepository","name":"infra"},"path":"./clusters/prod","interval":"10m"}}`)
	ksPath := "/apis/kustomize.toolkit.fluxcd.io/v1/namespaces/" + ns + "/kustomizations/infra"
	for i := 0; ; i++ {
		_, err := c.do(ctx, "PATCH", ksPath+"?fieldManager=test", ks, "application/apply-patch+yaml")
		if err == nil {
			break
		}
		if i > 30 {
			t.Fatalf("kustomization: %v", err)
		}
		time.Sleep(time.Second)
	}
	kst := []byte(`{"status":{"lastAppliedRevision":"main@sha1:def456","conditions":[{"type":"Ready","status":"False","reason":"BuildFailed","message":"kustomize build failed","lastTransitionTime":"2026-12-01T00:00:00Z"}]}}`)
	if _, err := c.do(ctx, "PATCH", ksPath+"/status", kst, "application/merge-patch+json"); err != nil {
		t.Fatalf("kustomization status: %v", err)
	}

	// Discovery sees what was created, with relationships, and never secrets.
	obs, err := p.Discover(ctx, conn)
	if err != nil {
		t.Fatal(err)
	}
	types := map[string]int{}
	for _, e := range obs.Entities {
		types[e.Type]++
		if strings.Contains(e.Type, "secret") {
			t.Fatalf("secret discovered: %+v", e)
		}
	}
	for _, typ := range []string{"k8s.cluster", "k8s.node", "k8s.namespace", "k8s.deployment", "k8s.service", "k8s.configmap", "gitops.application"} {
		if types[typ] == 0 {
			t.Fatalf("no %s discovered: %v", typ, types)
		}
	}
	rels := map[string]bool{}
	for _, rl := range obs.Relationships {
		rels[rl.Type+" "+rl.SrcRef[strings.LastIndex(rl.SrcRef, "/")+1:]+"->"+rl.DstRef[strings.LastIndex(rl.DstRef, "/")+1:]] = true
	}
	for _, e := range obs.Entities {
		if e.Type == "gitops.application" && e.Attrs["tool"] == "argocd" && (e.ObservedState["sync"] != "Synced" || e.ObservedState["health"] != "Healthy" || e.Attrs["repo"] != "https://git.example/shop.git") {
			t.Fatalf("argo application: %+v", e)
		}
		if e.Type == "gitops.application" && e.Attrs["tool"] == "flux-kustomization" && (e.ObservedState["ready"] != false || e.ObservedState["last_applied_revision"] != "main@sha1:def456") {
			t.Fatalf("flux kustomization: %+v", e)
		}
	}
	if g := obs.Coverage["gitops"].(map[string]any); g["argocd"] != 1 || g["flux-kustomization"] != 1 || g["flux-helmrelease"] != "not installed" {
		t.Fatalf("gitops coverage: %v", g)
	}
	if !rels["routes_to web->web"] || !rels["uses web->web-config"] || !rels["deploys_to shop->"+ns] {
		t.Fatalf("relationships: %v", rels)
	}

	// Delete a config map: verified gone; deleting again is a noop.
	run("kubernetes.delete", map[string]any{"kind": "ConfigMap", "namespace": ns, "name": "web-config", "wait_seconds": 20}, provider.Verified)
	if pl, err := p.Plan(ctx, conn, provider.ChangeRequest{Operation: "kubernetes.delete", Params: map[string]any{"kind": "ConfigMap", "namespace": ns, "name": "web-config"}}); err != nil || !pl.Noop {
		t.Fatalf("second delete must be a noop: %+v %v", pl, err)
	}
	// Outside the allowlist.
	if _, err := p.Plan(ctx, conn, provider.ChangeRequest{Operation: "kubernetes.delete", Params: map[string]any{"kind": "ConfigMap", "namespace": "kube-system", "name": "coredns"}}); err == nil {
		t.Fatal("kube-system is outside the allowlist")
	}
}
