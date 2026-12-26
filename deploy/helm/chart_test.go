// Package helmchart tests the AETHERION Helm chart: rendering rules offline, and a live
// installation into Kubernetes through AETHERION's own Helm provider.
package helmchart

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"helm.sh/helm/v3/pkg/action"
	"helm.sh/helm/v3/pkg/chart"
	"helm.sh/helm/v3/pkg/chart/loader"
	"helm.sh/helm/v3/pkg/chartutil"
	"helm.sh/helm/v3/pkg/registry"
	"sigs.k8s.io/yaml"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
	helmprov "github.com/aetherion/aetherion/providers/helm"
)

func load(t *testing.T) *chart.Chart {
	t.Helper()
	ch, err := loader.Load("aetherion")
	if err != nil {
		t.Fatal(err)
	}
	return ch
}

func render(t *testing.T, vals map[string]any) ([]map[string]any, error) {
	t.Helper()
	in := action.NewInstall(&action.Configuration{})
	in.DryRun, in.ClientOnly, in.ReleaseName, in.Namespace = true, true, "aeth", "platform"
	in.KubeVersion = &chartutil.KubeVersion{Version: "v1.31.0", Major: "1", Minor: "31"}
	rel, err := in.Run(load(t), vals)
	if err != nil {
		return nil, err
	}
	var docs []map[string]any
	for _, d := range strings.Split(rel.Manifest, "\n---") {
		var m map[string]any
		if err := yaml.Unmarshal([]byte(d), &m); err != nil {
			t.Fatalf("manifest is not YAML: %v\n%s", err, d)
		}
		if m != nil {
			docs = append(docs, m)
		}
	}
	return docs, nil
}

func dig(m any, path ...any) any {
	for _, p := range path {
		switch k := p.(type) {
		case string:
			mm, _ := m.(map[string]any)
			m = mm[k]
		case int:
			l, _ := m.([]any)
			if k >= len(l) {
				return nil
			}
			m = l[k]
		}
	}
	return m
}

func byKind(docs []map[string]any, kind, name string) map[string]any {
	for _, d := range docs {
		if d["kind"] == kind && dig(d, "metadata", "name") == name {
			return d
		}
	}
	return nil
}

func evalValues() map[string]any {
	return map[string]any{"secrets": map[string]any{"masterKey": strings.Repeat("ab", 32), "workerToken": strings.Repeat("w", 40), "bootstrapAdminPassword": "Admin-pw-123456"},
		"postgresql": map[string]any{"enabled": true, "password": "pg-pw"}}
}

func TestChartRenders(t *testing.T) {
	if _, err := render(t, map[string]any{}); err == nil || !strings.Contains(err.Error(), "required") {
		t.Fatalf("missing secrets must fail: %v", err)
	}
	docs, err := render(t, evalValues())
	if err != nil {
		t.Fatal(err)
	}
	sec := byKind(docs, "Secret", "aeth-aetherion-secrets")
	if url, _ := dig(sec, "stringData", "database-url").(string); !strings.Contains(url, "@aeth-aetherion-postgresql:5432/") {
		t.Fatalf("database url: %v", url)
	}
	for _, name := range []string{"aeth-aetherion-aetherd", "aeth-aetherion-worker"} {
		d := byKind(docs, "Deployment", name)
		if d == nil {
			t.Fatalf("%s missing", name)
		}
		pod := dig(d, "spec", "template", "spec")
		if dig(pod, "securityContext", "runAsNonRoot") != true || dig(pod, "automountServiceAccountToken") != false ||
			dig(pod, "securityContext", "seccompProfile", "type") != "RuntimeDefault" {
			t.Errorf("%s pod security: %v", name, dig(pod, "securityContext"))
		}
		c := dig(pod, "containers", 0)
		if dig(c, "securityContext", "readOnlyRootFilesystem") != true || dig(c, "securityContext", "allowPrivilegeEscalation") != false ||
			fmt.Sprint(dig(c, "securityContext", "capabilities", "drop")) != "[ALL]" {
			t.Errorf("%s container security: %v", name, dig(c, "securityContext"))
		}
		// Secrets reach containers only through secretKeyRef, never as literal values.
		b, _ := json.Marshal(dig(c, "env"))
		if bytes.Contains(b, []byte("pg-pw")) || bytes.Contains(b, []byte(strings.Repeat("w", 40))) || bytes.Contains(b, []byte("Admin-pw")) {
			t.Errorf("%s has a secret value in its environment", name)
		}
	}
	w := byKind(docs, "Deployment", "aeth-aetherion-worker")
	if dig(w, "spec", "replicas") != float64(2) || !strings.Contains(string(mustJSON(dig(w, "spec", "template", "spec", "containers", 0, "env"))), "http://aeth-aetherion:8080") {
		t.Fatalf("worker: %v", dig(w, "spec"))
	}
	if byKind(docs, "NetworkPolicy", "aeth-aetherion-aetherd") == nil || byKind(docs, "NetworkPolicy", "aeth-aetherion-postgresql") == nil {
		t.Fatal("network policies missing")
	}
	// Workers: no egress by default beyond aetherd and DNS; listed networks reach both the
	// NetworkPolicy and the worker's own egress allowlist.
	wp := byKind(docs, "NetworkPolicy", "aeth-aetherion-worker")
	if eg, _ := dig(wp, "spec", "egress").([]any); len(eg) != 2 || strings.Contains(string(mustJSON(wp)), "ipBlock") {
		t.Fatalf("worker egress must default to aetherd and DNS only: %s", mustJSON(dig(wp, "spec", "egress")))
	}
	if strings.Contains(string(mustJSON(w)), "AETHER_WORKER_EGRESS_ALLOW") {
		t.Fatal("egress allowlist set without networks")
	}
	vals := evalValues()
	vals["worker"] = map[string]any{"egress": map[string]any{"cidrs": []any{"10.20.0.0/16", "192.168.50.10/32"}}}
	docs, err = render(t, vals)
	if err != nil {
		t.Fatal(err)
	}
	wp = byKind(docs, "NetworkPolicy", "aeth-aetherion-worker")
	if eg := dig(wp, "spec", "egress").([]any); len(eg) != 3 || !strings.Contains(string(mustJSON(eg[2])), `"cidr":"10.20.0.0/16"`) {
		t.Fatalf("worker egress networks: %s", mustJSON(dig(wp, "spec", "egress")))
	}
	if !strings.Contains(string(mustJSON(byKind(docs, "Deployment", "aeth-aetherion-worker"))), `"value":"10.20.0.0/16,192.168.50.10/32"`) {
		t.Fatal("worker egress allowlist env missing")
	}
	vals["worker"] = map[string]any{"egress": map[string]any{"allowAll": true}}
	docs, err = render(t, vals)
	if err != nil {
		t.Fatal(err)
	}
	if b := string(mustJSON(byKind(docs, "NetworkPolicy", "aeth-aetherion-worker"))); !strings.Contains(b, "169.254.0.0/16") {
		t.Fatalf("allowAll must still exclude metadata: %s", b)
	}
	// Air-gapped: images come from the local registry, pinned by the bundle's signed digest.
	vals = evalValues()
	vals["global"] = map[string]any{"imageRegistry": "registry.local:5000/"}
	vals["image"] = map[string]any{"aetherd": map[string]any{"digest": "sha256:" + strings.Repeat("a", 64)}}
	docs, err = render(t, vals)
	if err != nil {
		t.Fatal(err)
	}
	img := func(kind, name string) any {
		return dig(byKind(docs, kind, name), "spec", "template", "spec", "containers", 0, "image")
	}
	if got := img("Deployment", "aeth-aetherion-aetherd"); got != "registry.local:5000/aetherion/aetherd@sha256:"+strings.Repeat("a", 64) {
		t.Fatalf("aetherd image: %v", got)
	}
	if got, _ := img("Deployment", "aeth-aetherion-worker").(string); !strings.HasPrefix(got, "registry.local:5000/aetherion/aeth-worker:") {
		t.Fatalf("worker image: %v", got)
	}
	if got, _ := img("StatefulSet", "aeth-aetherion-postgresql").(string); got != "registry.local:5000/postgres:17-alpine" {
		t.Fatalf("postgresql image: %v", got)
	}
	// existingSecret: the chart creates no Secret and references the given one.
	docs, err = render(t, map[string]any{"existingSecret": "mine"})
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range docs {
		if d["kind"] == "Secret" {
			t.Fatal("chart created a Secret although existingSecret is set")
		}
	}
	if !bytes.Contains(mustJSON(byKind(docs, "Deployment", "aeth-aetherion-aetherd")), []byte(`"name":"mine"`)) {
		t.Fatal("existingSecret not referenced")
	}
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

// TestLiveChart installs the chart with AETHERION's own Helm provider into k3s and checks the
// running installation: readiness, sign-in, and discovery done by an in-cluster worker.
func TestLiveChart(t *testing.T) {
	server := providertest.Env(t, "AETHER_TEST_K8S_SERVER", "scripts/test-targets.sh up")
	regURL := providertest.Env(t, "AETHER_TEST_REGISTRY", "scripts/test-targets.sh observability")
	token, _ := os.ReadFile(os.Getenv("AETHER_TEST_K8S_TOKEN"))
	ca, _ := os.ReadFile(os.Getenv("AETHER_TEST_K8S_CA"))
	tok := strings.TrimSpace(string(token))
	ns := "aeth-chart"
	kube := &kubeClient{server: server, token: tok, ca: ca}
	kube.ensureNamespace(t, ns)

	// Package and push the chart, as a release pipeline would.
	ch := load(t)
	ver := fmt.Sprintf("0.1.0-test.%d", time.Now().Unix())
	ch.Metadata.Version = ver
	dir := t.TempDir()
	path, err := chartutil.Save(ch, dir)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	reg := strings.TrimPrefix(regURL, "http://") + "/charts"
	rc, err := registry.NewClient(registry.ClientOptPlainHTTP(), registry.ClientOptWriter(io.Discard), registry.ClientOptCredentialsFile(dir+"/c.json"))
	if err != nil {
		t.Fatal(err)
	}
	res, err := rc.Push(data, reg+"/aetherion:"+ver)
	if err != nil {
		t.Fatal(err)
	}

	pw := randHex(12)
	vals := evalValues()
	vals["secrets"].(map[string]any)["bootstrapAdminPassword"] = pw
	vals["secrets"].(map[string]any)["masterKey"] = randHex(32)
	vals["postgresql"].(map[string]any)["password"] = randHex(12)
	tag := os.Getenv("AETHER_TEST_CHART_IMAGES") // set by scripts/test-targets.sh chart-images
	vals["image"] = map[string]any{"aetherd": map[string]any{"tag": tag, "pullPolicy": "Never"}, "worker": map[string]any{"tag": tag, "pullPolicy": "Never"}}
	vals["aetherd"] = map[string]any{"persistence": map[string]any{"size": "1Gi"}}
	vals["postgresql"].(map[string]any)["size"] = "1Gi"

	p := helmprov.New()
	conn := provider.Connection{ID: "helm", Secret: tok, Config: map[string]any{"server": server, "ca_cert": string(ca), "registry": reg, "registry_plain_http": true, "namespaces": []any{ns}}}
	params := map[string]any{"release": "aeth", "namespace": ns, "chart": "aetherion", "version": ver, "digest": res.Manifest.Digest, "values": vals, "timeout_seconds": 600}
	t.Cleanup(func() {
		if os.Getenv("AETHER_TEST_KEEP") == "" {
			_, _ = p.Apply(context.Background(), conn, provider.ChangeRequest{Operation: "helm.uninstall", Params: map[string]any{"release": "aeth", "namespace": ns}})
			kube.do(t, "DELETE", "/api/v1/namespaces/"+ns, nil, nil)
		}
	})
	// The plan renders the chart against the API server (server-side dry run): every object
	// must be accepted by Kubernetes as it is.
	pl := providertest.Plan(t, p, conn, "helm.upgrade", params)
	kinds := map[string]int{}
	for _, c := range pl.Changes {
		kinds[c.Type]++
	}
	t.Logf("server-side dry run accepted: %v", kinds)
	if len(pl.Changes) < 9 {
		t.Fatalf("plan: %+v", pl.Changes)
	}
	if tag == "" {
		t.Skip("SKIPPED install: images not loaded into the cluster (scripts/test-targets.sh chart-images)")
	}
	providertest.Cycle(t, p, conn, "helm.upgrade", params, provider.Verified)

	base := kube.portForward(t, ns, "app.kubernetes.io/instance=aeth,app.kubernetes.io/component=aetherd", 8080)
	if code := app(t, base, "", "GET", "/readyz", nil, nil); code != 200 {
		t.Fatalf("readyz: %d", code)
	}
	var login struct{ Token string }
	if code := app(t, base, "", "POST", "/api/v1/auth/login", map[string]any{"email": "admin@aetherion.local", "password": pw}, &login); code != 200 || login.Token == "" {
		t.Fatalf("login: %d", code)
	}
	var created struct{ Connection struct{ ID string } }
	if code := app(t, base, login.Token, "POST", "/api/v1/orgs/acme/connections", map[string]any{"name": "sim", "provider": "simulated", "discover": true}, &created); code != 201 {
		t.Fatalf("create connection: %d", code)
	}
	deadline := time.Now().Add(90 * time.Second)
	for {
		var got struct{ Connection struct{ Status string } }
		app(t, base, login.Token, "GET", "/api/v1/orgs/acme/connections/"+created.Connection.ID, nil, &got)
		if got.Connection.Status == "connected" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("an in-cluster worker did not discover the connection (status %q)", got.Connection.Status)
		}
		time.Sleep(2 * time.Second)
	}
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// TestResilientProfile renders the resilient multi-node profile (CAP-DPL-003): several aetherd
// replicas on a ReadWriteMany blob volume with an external PostgreSQL, rolling updates, spread
// over nodes and a disruption budget; and refuses the combinations that would lose data.
// TestCellReportingValues: a cell installed by the chart reports to a global plane with its
// token from the secret, never as a literal environment value (managed-cell, hybrid-global).
func TestCellReportingValues(t *testing.T) {
	v := evalValues()
	v["config"] = map[string]any{"directoryUrl": "https://global.example"}
	if _, err := render(t, v); err == nil || !strings.Contains(err.Error(), "secrets.directoryToken") {
		t.Fatalf("directory URL without a token must fail: %v", err)
	}
	v["secrets"].(map[string]any)["directoryToken"] = "aethcell_" + strings.Repeat("d", 64)
	docs, err := render(t, v)
	if err != nil {
		t.Fatal(err)
	}
	env := string(mustJSON(dig(byKind(docs, "Deployment", "aeth-aetherion-aetherd"), "spec", "template", "spec", "containers", 0, "env")))
	if !strings.Contains(env, `"AETHER_DIRECTORY_URL","value":"https://global.example"`) || !strings.Contains(env, `"key":"directory-token"`) || strings.Contains(env, "aethcell_") {
		t.Fatalf("aetherd env: %s", env)
	}
	if dig(byKind(docs, "Secret", "aeth-aetherion-secrets"), "stringData", "directory-token") == nil {
		t.Fatal("secret has no directory-token")
	}
	docs, err = render(t, evalValues())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(mustJSON(docs)), "DIRECTORY") {
		t.Fatal("directory settings rendered without config.directoryUrl")
	}
}

func TestResilientProfile(t *testing.T) {
	base := func(extra map[string]any) map[string]any {
		v := map[string]any{"existingSecret": "aeth-prod", "aetherd": map[string]any{"replicas": 3, "persistence": map[string]any{"accessMode": "ReadWriteMany", "storageClass": "cephfs"}}}
		for k, x := range extra {
			v[k] = x
		}
		return v
	}
	for name, vals := range map[string]map[string]any{
		"ReadWriteMany":                        {"existingSecret": "s", "aetherd": map[string]any{"replicas": 2}},
		"shared persistence":                   {"existingSecret": "s", "aetherd": map[string]any{"replicas": 2, "persistence": map[string]any{"enabled": false}}},
		"external highly available PostgreSQL": base(map[string]any{"postgresql": map[string]any{"enabled": true, "password": "x"}}),
	} {
		if _, err := render(t, vals); err == nil || !strings.Contains(err.Error(), name) {
			t.Fatalf("%s: want refusal, got %v", name, err)
		}
	}
	docs, err := render(t, base(nil))
	if err != nil {
		t.Fatal(err)
	}
	d := byKind(docs, "Deployment", "aeth-aetherion-aetherd")
	spec := d["spec"].(map[string]any)
	if fmt.Sprint(spec["replicas"]) != "3" || spec["strategy"].(map[string]any)["type"] != "RollingUpdate" {
		t.Fatalf("aetherd spec: %v %v", spec["replicas"], spec["strategy"])
	}
	tsc := spec["template"].(map[string]any)["spec"].(map[string]any)["topologySpreadConstraints"].([]any)
	if len(tsc) != 2 || tsc[0].(map[string]any)["topologyKey"] != "kubernetes.io/hostname" {
		t.Fatalf("spread: %v", tsc)
	}
	pvc := byKind(docs, "PersistentVolumeClaim", "aeth-aetherion-blobs")
	if fmt.Sprint(pvc["spec"].(map[string]any)["accessModes"]) != "[ReadWriteMany]" {
		t.Fatalf("pvc: %v", pvc["spec"])
	}
	pdb := byKind(docs, "PodDisruptionBudget", "aeth-aetherion-aetherd")
	if pdb == nil || fmt.Sprint(pdb["spec"].(map[string]any)["minAvailable"]) != "2" {
		t.Fatalf("pdb: %v", pdb)
	}
	// One replica stays as it was: Recreate, no budget.
	one, _ := render(t, evalValues())
	if byKind(one, "PodDisruptionBudget", "aeth-aetherion-aetherd") != nil {
		t.Fatal("a single replica gets no disruption budget")
	}
}
