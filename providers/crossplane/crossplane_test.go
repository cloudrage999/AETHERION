package crossplane

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/kubeapi"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

func TestParse(t *testing.T) {
	bad := []provider.ChangeRequest{
		{Operation: "crossplane.install_package", Params: map[string]any{"kind": "provider", "name": "p", "package": "xpkg.crossplane.io/crossplane-contrib/provider-aws-s3:latest"}},
		{Operation: "crossplane.install_package", Params: map[string]any{"kind": "provider", "name": "p", "package": "xpkg.crossplane.io/crossplane-contrib/provider-aws-s3"}},
		{Operation: "crossplane.install_package", Params: map[string]any{"kind": "plugin", "name": "p", "package": "xpkg.crossplane.io/a/b:v1.0.0"}},
		{Operation: "crossplane.create_resource", Params: map[string]any{"api_version": "pkg.crossplane.io/v1", "kind": "Provider", "name": "x", "spec": map[string]any{}}},
		{Operation: "crossplane.create_resource", Params: map[string]any{"api_version": "platform.example.org/v1", "kind": "XBucket", "name": "x"}},
		{Operation: "crossplane.create_resource", Params: map[string]any{"api_version": "platform.example.org/v1", "kind": "XBucket", "name": "x", "spec": map[string]any{"crossplane": map[string]any{}}}},
	}
	for _, r := range bad {
		if _, err := parse(r); err == nil {
			t.Fatalf("accepted %+v", r)
		}
	}
	for _, ok := range []string{"xpkg.crossplane.io/crossplane-contrib/provider-aws-s3:v2.0.0", "xpkg.upbound.io/upbound/provider-family-aws@sha256:" + strings.Repeat("ab", 32)} {
		if !pinnedRe.MatchString(ok) {
			t.Fatal(ok)
		}
	}
}

const xGroup = "platform.aeth.test"

// simulate plays Crossplane's package, XRD and composite controllers against the real CRDs
// when pods cannot run: packages become Installed and Healthy (unless named bad-*), XRDs
// Established, composite resources Synced and Ready with one composed resource reference.
func simulate(ctx context.Context, c *kubeapi.Client, xrPath string) {
	for ctx.Err() == nil {
		for _, plural := range pkgPlural {
			items, _ := c.List(ctx, kubeapi.Path(pkgGV, "", plural, ""))
			for _, it := range items {
				n := kubeapi.Str(it, "metadata", "name")
				if cond(it, "Installed") {
					continue
				}
				healthy := "True"
				if strings.HasPrefix(n, "bad-") {
					healthy = "False"
				}
				c.MergePatch(ctx, kubeapi.Path(pkgGV, "", plural, n)+"/status", map[string]any{"status": map[string]any{"currentRevision": n + "-abc123",
					"conditions": []any{cnd("Installed", "True"), cnd("Healthy", healthy)}}})
			}
		}
		xs, _ := c.List(ctx, kubeapi.Path(xGV, "", "compositeresourcedefinitions", ""))
		for _, it := range xs {
			if !cond(it, "Established") {
				c.MergePatch(ctx, kubeapi.Path(xGV, "", "compositeresourcedefinitions", kubeapi.Str(it, "metadata", "name"))+"/status",
					map[string]any{"status": map[string]any{"conditions": []any{cnd("Established", "True"), cnd("Offered", "True")}}})
			}
		}
		items, _ := c.List(ctx, xrPath)
		for _, it := range items {
			if cond(it, "Ready") {
				continue
			}
			n, ns := kubeapi.Str(it, "metadata", "name"), kubeapi.Str(it, "metadata", "namespace")
			p := kubeapi.Path(xGroup+"/v1alpha1", ns, "xbuckets", n)
			c.MergePatch(ctx, p, map[string]any{"spec": map[string]any{"crossplane": map[string]any{"resourceRefs": []any{map[string]any{"apiVersion": "s3.aws.m.upbound.io/v1beta1", "kind": "Bucket", "name": n + "-x7k2"}}}}})
			c.MergePatch(ctx, p+"/status", map[string]any{"status": map[string]any{"conditions": []any{cnd("Synced", "True"), cnd("Ready", "True")}}})
		}
		time.Sleep(300 * time.Millisecond)
	}
}

func cnd(t, s string) map[string]any {
	return map[string]any{"type": t, "status": s, "reason": "Simulated", "lastTransitionTime": time.Now().UTC().Format(time.RFC3339)}
}

// TestLiveCrossplane drives the provider against Crossplane's CRDs on a real API server, with
// a namespaced XRD and its composite CRD. Without AETHER_TEST_CROSSPLANE_LIVE the controllers
// are simulated (see simulate) and the XRD's composite CRD is created by the test as Crossplane
// would; with it (CI kind job) real Crossplane does both and installs a real function package.
func TestLiveCrossplane(t *testing.T) {
	p := New()
	p.Poll = 300 * time.Millisecond
	providertest.Describe(t, p)
	srv := providertest.Env(t, "AETHER_TEST_K8S_SERVER", "scripts/test-targets.sh k3s")
	providertest.Env(t, "AETHER_TEST_CROSSPLANE_CRDS", "scripts/test-targets.sh crossplane-crds")
	tok, _ := os.ReadFile(os.Getenv("AETHER_TEST_K8S_TOKEN"))
	ca, _ := os.ReadFile(os.Getenv("AETHER_TEST_K8S_CA"))
	conn := provider.Connection{ID: "xp", Secret: string(tok), Config: map[string]any{"server": srv, "ca_cert": string(ca), "wait_seconds": 300}}
	live := os.Getenv("AETHER_TEST_CROSSPLANE_LIVE") != ""
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c, err := kubeapi.New(conn, "crossplane-test")
	if err != nil {
		t.Fatal(err)
	}
	sfx := fmt.Sprint(time.Now().UnixNano() % 1e6)
	ns := "aeth-xp-" + sfx
	c.Create(ctx, "/api/v1/namespaces", map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": ns}}, false)
	t.Cleanup(func() { c.Delete(context.Background(), "/api/v1/namespaces/"+ns) })

	xrdName := "xbuckets." + xGroup
	if x, _ := c.Get(ctx, kubeapi.Path(xGV, "", "compositeresourcedefinitions", xrdName)); x == nil {
		_, err := c.Create(ctx, "/apis/apiextensions.crossplane.io/v2/compositeresourcedefinitions", map[string]any{"apiVersion": "apiextensions.crossplane.io/v2", "kind": "CompositeResourceDefinition",
			"metadata": map[string]any{"name": xrdName},
			"spec": map[string]any{"group": xGroup, "scope": "Namespaced", "names": map[string]any{"kind": "XBucket", "plural": "xbuckets"},
				"versions": []any{map[string]any{"name": "v1alpha1", "served": true, "referenceable": true, "schema": map[string]any{"openAPIV3Schema": map[string]any{"type": "object",
					"properties": map[string]any{"spec": map[string]any{"type": "object", "properties": map[string]any{"region": map[string]any{"type": "string"}}}}}}}}}}, false)
		if err != nil {
			t.Fatal(err)
		}
	}
	if !live {
		// What Crossplane's XRD controller does: serve the composite resource as a CRD.
		if crd, _ := c.Get(ctx, "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/"+xrdName); crd == nil {
			if _, err := c.Create(ctx, "/apis/apiextensions.k8s.io/v1/customresourcedefinitions", map[string]any{"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
				"metadata": map[string]any{"name": xrdName},
				"spec": map[string]any{"group": xGroup, "scope": "Namespaced", "names": map[string]any{"kind": "XBucket", "plural": "xbuckets", "listKind": "XBucketList", "singular": "xbucket"},
					"versions": []any{map[string]any{"name": "v1alpha1", "served": true, "storage": true, "subresources": map[string]any{"status": map[string]any{}},
						"schema": map[string]any{"openAPIV3Schema": map[string]any{"type": "object", "x-kubernetes-preserve-unknown-fields": true}}}}}}, false); err != nil {
				t.Fatal(err)
			}
			time.Sleep(2 * time.Second)
		}
		go simulate(ctx, c, kubeapi.Path(xGroup+"/v1alpha1", "", "xbuckets", ""))
	}
	deadline := time.Now().Add(120 * time.Second)
	for {
		x, _ := c.Get(ctx, kubeapi.Path(xGV, "", "compositeresourcedefinitions", xrdName))
		if cond(x, "Established") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("XRD not established")
		}
		time.Sleep(time.Second)
	}

	fn := "aeth-fn-" + sfx
	t.Cleanup(func() { c.Delete(context.Background(), kubeapi.Path(pkgGV, "", "functions", fn)) })
	providertest.Cycle(t, p, conn, "crossplane.install_package", map[string]any{"kind": "function", "name": fn, "package": "xpkg.crossplane.io/crossplane-contrib/function-patch-and-transform:v0.8.2"}, provider.Verified)
	if pl := providertest.Plan(t, p, conn, "crossplane.install_package", map[string]any{"kind": "function", "name": fn, "package": "xpkg.crossplane.io/crossplane-contrib/function-patch-and-transform:v0.8.2"}); !pl.Noop {
		t.Fatal("installed package is not a noop")
	}
	if !live {
		bad := "bad-" + sfx
		t.Cleanup(func() { c.Delete(context.Background(), kubeapi.Path(pkgGV, "", "providers", bad)) })
		short := provider.Connection{ID: "xp", Secret: conn.Secret, Config: map[string]any{"server": srv, "ca_cert": string(ca), "wait_seconds": 3}}
		providertest.Cycle(t, p, short, "crossplane.install_package", map[string]any{"kind": "provider", "name": bad, "package": "xpkg.crossplane.io/crossplane-contrib/provider-nop:v0.4.0"}, provider.VerifyFailed)
	}

	xr := map[string]any{"api_version": xGroup + "/v1alpha1", "kind": "XBucket", "name": "data-" + sfx, "namespace": ns}
	providertest.Refused(t, p, conn, "crossplane.create_resource", map[string]any{"api_version": xGroup + "/v1alpha1", "kind": "XBucket", "name": "data-" + sfx, "spec": map[string]any{}}) // no namespace
	limited := provider.Connection{ID: "xp", Secret: conn.Secret, Config: map[string]any{"server": srv, "ca_cert": string(ca), "namespaces": []any{"other"}}}
	providertest.Refused(t, p, limited, "crossplane.create_resource", map[string]any{"api_version": xGroup + "/v1alpha1", "kind": "XBucket", "name": "data-" + sfx, "namespace": ns, "spec": map[string]any{}})
	providertest.Refused(t, p, conn, "crossplane.create_resource", map[string]any{"api_version": xGroup + "/v9", "kind": "XBucket", "name": "data-" + sfx, "namespace": ns, "spec": map[string]any{}})
	create := map[string]any{"spec": map[string]any{"region": "eu-west-1"}}
	for k, v := range xr {
		create[k] = v
	}
	if !live {
		pl, _ := providertest.Cycle(t, p, conn, "crossplane.create_resource", create, provider.Verified)
		if len(pl.Warnings) != 1 {
			t.Fatalf("plan: %+v", pl)
		}
		obs, n := providertest.Discover(t, p, conn)
		if n["crossplane.function"] < 1 || n["crossplane.xrd"] < 1 || n["crossplane.composite"] < 1 {
			t.Fatalf("discovered %v", n)
		}
		for _, e := range obs.Entities {
			if e.Type == "crossplane.composite" && e.Name == "data-"+sfx && (e.ObservedState["ready"] != true || len(e.Attrs["composed_resources"].([]string)) != 1) {
				t.Fatalf("composite: %+v", e)
			}
		}
		dpl, _ := providertest.Cycle(t, p, conn, "crossplane.delete_resource", xr, provider.Verified)
		if dpl.Facts["composed_resources"] != 1 {
			t.Fatalf("delete plan: %+v", dpl.Facts)
		}
	}
	providertest.Cycle(t, p, conn, "crossplane.remove_package", map[string]any{"kind": "function", "name": fn}, provider.Verified)
}
