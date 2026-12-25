package api_test

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/kubeapi"
)

// TestK8sMigration moves an application namespace (config map, secret, service account, role
// binding, claim, service, deployment) between two Kubernetes connections on a real API server
// (k3s), into a prefixed namespace so one cluster can be both ends: copy passes in a worker,
// verification by portable hash, a change on the source blocking cutover until synced again,
// and a two-person cutover with evidence (CAP-MIG-024).
func TestK8sMigration(t *testing.T) {
	srv := os.Getenv("AETHER_TEST_K8S_SERVER")
	if srv == "" {
		t.Skip("AETHER_TEST_K8S_SERVER not set (scripts/test-targets.sh k3s)")
	}
	tokb, _ := os.ReadFile(os.Getenv("AETHER_TEST_K8S_TOKEN"))
	cab, _ := os.ReadFile(os.Getenv("AETHER_TEST_K8S_CA"))
	kc, err := kubeapi.New(provider.Connection{Secret: string(tokb), Config: map[string]any{"server": srv, "ca_cert": string(cab)}}, "test")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	sfx := fmt.Sprint(time.Now().UnixNano() % 1e6)
	ns, prefix := "shop-"+sfx, "dr-"
	for _, n := range []string{ns, prefix + ns} {
		n := n
		t.Cleanup(func() { kc.Delete(context.Background(), "/api/v1/namespaces/"+n) })
	}
	mk := func(path string, obj map[string]any) {
		t.Helper()
		if _, err := kc.Create(ctx, path, obj, false); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
	}
	mk("/api/v1/namespaces", map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": ns, "labels": map[string]any{"team": "shop"}}})
	p := "/api/v1/namespaces/" + ns
	mk(p+"/configmaps", map[string]any{"apiVersion": "v1", "kind": "ConfigMap", "metadata": map[string]any{"name": "app"}, "data": map[string]any{"MODE": "live"}})
	mk(p+"/secrets", map[string]any{"apiVersion": "v1", "kind": "Secret", "metadata": map[string]any{"name": "db"}, "stringData": map[string]any{"password": "s3cret-value"}})
	mk(p+"/serviceaccounts", map[string]any{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": map[string]any{"name": "shop"}})
	mk("/apis/rbac.authorization.k8s.io/v1/namespaces/"+ns+"/rolebindings", map[string]any{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding", "metadata": map[string]any{"name": "shop-view"},
		"roleRef": map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "view"}, "subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "shop", "namespace": ns}}})
	mk(p+"/persistentvolumeclaims", map[string]any{"apiVersion": "v1", "kind": "PersistentVolumeClaim", "metadata": map[string]any{"name": "data"},
		"spec": map[string]any{"accessModes": []any{"ReadWriteOnce"}, "resources": map[string]any{"requests": map[string]any{"storage": "1Gi"}}}})
	mk(p+"/services", map[string]any{"apiVersion": "v1", "kind": "Service", "metadata": map[string]any{"name": "web"},
		"spec": map[string]any{"selector": map[string]any{"app": "web"}, "ports": []any{map[string]any{"port": 80, "targetPort": 8080}}}})
	mk("/apis/apps/v1/namespaces/"+ns+"/deployments", map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": map[string]any{"name": "web", "labels": map[string]any{"app": "web"}},
		"spec": map[string]any{"replicas": 2, "selector": map[string]any{"matchLabels": map[string]any{"app": "web"}},
			"template": map[string]any{"metadata": map[string]any{"labels": map[string]any{"app": "web"}},
				"spec": map[string]any{"serviceAccountName": "shop", "containers": []any{map[string]any{"name": "web", "image": "nginx:1.27", "envFrom": []any{map[string]any{"configMapRef": map[string]any{"name": "app"}}}}}}}}})
	time.Sleep(2 * time.Second) // let the deployment controller create its ReplicaSet (owned, so not copied)

	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": "k3s-token", "value": string(tokb)}, 201)["ref"].(string)
	conn := func(name string) string {
		return m(e.do("POST", o+"/connections", tok, map[string]any{"name": name, "provider": "kubernetes", "secret_ref": ref,
			"config": map[string]any{"server": srv, "ca_cert": string(cab)}}, 201)["connection"])["id"].(string)
	}
	old, nw := conn("old-cluster"), conn("new-cluster")
	base := map[string]any{"name": "move shop", "source_connection_id": old, "target_connection_id": nw, "repositories": []string{ns}, "target_prefix": prefix}
	e.do("POST", o+"/k8s-migrations", tok, merge(base, map[string]any{"repositories": []string{"kube-system"}}), 400)
	e.do("POST", o+"/k8s-migrations", tok, merge(base, map[string]any{"repositories": []string{}}), 400)
	e.do("POST", o+"/k8s-migrations", tok, merge(base, map[string]any{"target_connection_id": old, "target_prefix": ""}), 400)
	mig := e.do("POST", o+"/k8s-migrations", tok, base, 201)
	if mig["kind"] != "k8s" {
		t.Fatalf("kind: %v", mig)
	}
	path := o + "/k8s-migrations/" + mig["id"].(string)
	wait := func(st string) map[string]any {
		var cur map[string]any
		e.drive(func() bool {
			cur = e.do("GET", path, tok, nil, 200)
			s := cur["status"].(string)
			return s == st || s == "failed"
		})
		if cur["status"] != st {
			t.Fatalf("want %s: %v", st, cur)
		}
		return cur
	}
	e.do("POST", path+"/sync", tok, nil, 202)
	sr := m(wait("synced")["sync_result"])
	if m(sr["counts"])["copied"] != float64(7) || sr["ok"] != true {
		t.Fatalf("first sync: %v", sr)
	}
	e.do("POST", path+"/verify", tok, nil, 202)
	if v := m(wait("verified")["verification"]); m(v["counts"])["verified"] != float64(7) {
		t.Fatalf("verification: %v", v)
	}
	// The target cluster assigned its own service IP; the deployment and the binding moved.
	tgt := prefix + ns
	svcA, _ := kc.Get(ctx, p+"/services/web")
	svcB, _ := kc.Get(ctx, "/api/v1/namespaces/"+tgt+"/services/web")
	if svcB == nil || kubeapi.Str(svcA, "spec", "clusterIP") == kubeapi.Str(svcB, "spec", "clusterIP") {
		t.Fatalf("service on target: %v", svcB)
	}
	if d, _ := kc.Get(ctx, "/apis/apps/v1/namespaces/"+tgt+"/deployments/web"); kubeapi.Int(d, "spec", "replicas") != 2 {
		t.Fatalf("deployment on target: %v", d)
	}
	rb, _ := kc.Get(ctx, "/apis/rbac.authorization.k8s.io/v1/namespaces/"+tgt+"/rolebindings/shop-view")
	if s := kubeapi.Field(rb, "subjects").([]any)[0].(map[string]any); s["namespace"] != tgt {
		t.Fatalf("role binding subject not moved: %v", s)
	}

	// The source changes: verification fails and cutover waits for another pass.
	if _, err := kc.MergePatch(ctx, p+"/configmaps/app", map[string]any{"data": map[string]any{"MODE": "maintenance"}}); err != nil {
		t.Fatal(err)
	}
	e.do("POST", path+"/verify", tok, nil, 202)
	if v := m(wait("synced")["verification"]); m(v["counts"])["mismatch"] != float64(1) {
		t.Fatalf("verification after a change: %v", v)
	}
	e.do("POST", path+"/cutover", tok, map[string]any{"reason": "move"}, 409)
	e.do("POST", path+"/sync", tok, nil, 202)
	if c := m(m(wait("synced")["sync_result"])["counts"]); c["copied"] != float64(1) || c["unchanged"] != float64(6) {
		t.Fatalf("second sync: %v", c)
	}
	e.do("POST", path+"/verify", tok, nil, 202)
	wait("verified")
	e.do("POST", path+"/cutover", tok, map[string]any{"reason": "move shop to the DR namespace"}, 200)
	e.do("POST", o+"/members", tok, map[string]any{"email": "gus@example.test", "display_name": "Gus", "role": "approver", "password": "gus-long-password"}, 201)
	gus := e.login("gus@example.test", "gus-long-password")
	if done := e.do("POST", path+"/cutover/decision", gus, map[string]any{"approve": true, "note": "DNS points at the DR ingress"}, 200); done["status"] != "cut_over" || done["evidence_id"] == nil {
		t.Fatalf("cutover: %v", done)
	}
	if cm, _ := kc.Get(ctx, "/api/v1/namespaces/"+tgt+"/configmaps/app"); kubeapi.Str(cm, "data", "MODE") != "maintenance" {
		t.Fatalf("config map on target: %v", cm)
	}
}
