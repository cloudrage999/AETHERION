package helm

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"helm.sh/helm/v3/pkg/chart"
	"helm.sh/helm/v3/pkg/chartutil"
	"helm.sh/helm/v3/pkg/registry"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

func TestConfig(t *testing.T) {
	p := New()
	providertest.Describe(t, p)
	for _, c := range []map[string]any{{"server": "http://x", "registry": "r/c"}, {"server": "https://x", "registry": "https://r/c?x"}} {
		if p.ValidateConfig(c) == nil {
			t.Errorf("%v accepted", c)
		}
	}
	cfg, _ := parseConfig(map[string]any{"server": "https://x", "registry": "r/c", "namespaces": []any{"apps"}})
	if err := checkScope(cfg, "apps", "---\napiVersion: v1\nkind: Namespace\nmetadata: {name: evil}\n"); err == nil {
		t.Fatal("cluster-scoped resource accepted")
	}
	if err := checkScope(cfg, "apps", "---\napiVersion: v1\nkind: ConfigMap\nmetadata: {name: x, namespace: kube-system}\n"); err == nil {
		t.Fatal("foreign namespace accepted")
	}
}

// pushChart packages a small chart (a ConfigMap and a Service) and pushes it to the registry.
func pushChart(t *testing.T, reg, name, version, extra string) string {
	t.Helper()
	ch := &chart.Chart{Metadata: &chart.Metadata{APIVersion: "v2", Name: name, Version: version, AppVersion: version},
		Values: map[string]any{"greeting": "hello"},
		Templates: []*chart.File{
			{Name: "templates/cm.yaml", Data: []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {{ .Release.Name }}-config\ndata:\n  greeting: {{ .Values.greeting | quote }}\n  version: " + version + "\n")},
			{Name: "templates/svc.yaml", Data: []byte("apiVersion: v1\nkind: Service\nmetadata:\n  name: {{ .Release.Name }}\nspec:\n  ports: [{port: 80}]\n  selector: {app: {{ .Release.Name }}}\n")},
		}}
	if extra != "" {
		ch.Templates = append(ch.Templates, &chart.File{Name: "templates/extra.yaml", Data: []byte(extra)})
	}
	dir := t.TempDir()
	path, err := chartutil.Save(ch, dir)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	rc, err := registry.NewClient(registry.ClientOptPlainHTTP(), registry.ClientOptWriter(&bytes.Buffer{}), registry.ClientOptCredentialsFile(dir+"/c.json"))
	if err != nil {
		t.Fatal(err)
	}
	res, err := rc.Push(data, fmt.Sprintf("%s/%s:%s", reg, name, version))
	if err != nil {
		t.Fatal(err)
	}
	return res.Manifest.Digest
}

func TestLiveHelm(t *testing.T) {
	p := New()
	server := providertest.Env(t, "AETHER_TEST_K8S_SERVER", "scripts/test-targets.sh up")
	regURL := providertest.Env(t, "AETHER_TEST_REGISTRY", "scripts/test-targets.sh observability")
	token, _ := os.ReadFile(os.Getenv("AETHER_TEST_K8S_TOKEN"))
	ca, _ := os.ReadFile(os.Getenv("AETHER_TEST_K8S_CA"))
	reg := strings.TrimPrefix(regURL, "http://") + "/charts"
	ns := "default"
	conn := provider.Connection{ID: "helm", Secret: strings.TrimSpace(string(token)), Config: map[string]any{"server": server, "ca_cert": string(ca),
		"registry": reg, "registry_plain_http": true, "namespaces": []any{ns}}}
	ctx := context.Background()
	if err := p.Health(ctx, conn); err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("aeth-demo-%d", time.Now().UnixNano()%1e6)
	d1 := pushChart(t, reg, name, "0.1.0", "")
	d2 := pushChart(t, reg, name, "0.2.0", "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {{ .Release.Name }}-extra\ndata: {a: b}\n")
	rel := "shop-" + name[len(name)-6:]
	base := map[string]any{"release": rel, "namespace": ns, "chart": name}
	with := func(kv ...any) map[string]any {
		m := map[string]any{}
		for k, v := range base {
			m[k] = v
		}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i].(string)] = kv[i+1]
		}
		return m
	}

	providertest.Refused(t, p, conn, "helm.upgrade", with("version", "^0.1"))
	providertest.Refused(t, p, conn, "helm.upgrade", with("version", "0.1.0", "digest", d2))
	providertest.Refused(t, p, conn, "helm.upgrade", with("version", "0.1.0", "namespace", "kube-system"))

	install := with("version", "0.1.0", "digest", d1, "values", map[string]any{"greeting": "hi"})
	pl := providertest.Plan(t, p, conn, "helm.upgrade", install)
	if len(pl.Changes) != 3 || pl.Changes[0].Action != "create" || pl.Facts["digest"] != d1 {
		t.Fatalf("install plan: %+v", pl)
	}
	providertest.Cycle(t, p, conn, "helm.upgrade", install, provider.Verified)
	if pl := providertest.Plan(t, p, conn, "helm.upgrade", install); !pl.Noop {
		t.Fatalf("same chart and values must be a noop: %+v", pl.Changes)
	}

	up := with("version", "0.2.0", "values", map[string]any{"greeting": "hi"})
	pl = providertest.Plan(t, p, conn, "helm.upgrade", up)
	acts := map[string]int{}
	for _, c := range pl.Changes[1:] {
		acts[c.Action]++
	}
	if acts["create"] != 1 || acts["update"] != 1 || pl.Facts["current_revision"] != 1 {
		t.Fatalf("upgrade plan: %+v %v", pl.Changes, pl.Facts)
	}
	providertest.Cycle(t, p, conn, "helm.upgrade", up, provider.Verified)

	pl = providertest.Plan(t, p, conn, "helm.rollback", with("revision", 1))
	if pl.Facts["to_version"] != "0.1.0" || !strings.Contains(fmt.Sprint(pl.Changes), "delete") {
		t.Fatalf("rollback plan: %+v", pl)
	}
	providertest.Cycle(t, p, conn, "helm.rollback", with("revision", 1), provider.Verified)

	if _, n := providertest.Discover(t, p, conn); n["helm.release"] < 1 {
		t.Fatalf("discovered %v", n)
	}
	pl = providertest.Plan(t, p, conn, "helm.uninstall", base)
	if len(pl.Changes) != 3 {
		t.Fatalf("uninstall plan: %+v", pl.Changes)
	}
	providertest.Cycle(t, p, conn, "helm.uninstall", base, provider.Verified)
	if pl := providertest.Plan(t, p, conn, "helm.uninstall", base); !pl.Noop {
		t.Fatal("uninstalling twice is a noop")
	}
}
