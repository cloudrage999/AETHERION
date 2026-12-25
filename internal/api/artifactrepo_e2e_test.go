package api_test

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// pushImage writes a small OCI image (one config blob, no layers) and tags it.
func pushImage(t *testing.T, base, repo string, tags ...string) string {
	t.Helper()
	cfg := make([]byte, 64)
	_, _ = rand.Read(cfg)
	sum := sha256.Sum256(cfg)
	cd := "sha256:" + hex.EncodeToString(sum[:])
	resp, err := http.Post(base+"/v2/"+repo+"/blobs/uploads/", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	loc := resp.Header.Get("Location")
	if !strings.HasPrefix(loc, "http") {
		loc = base + loc
	}
	sep := "?"
	if strings.Contains(loc, "?") {
		sep = "&"
	}
	req, _ := http.NewRequest("PUT", loc+sep+"digest="+cd, bytes.NewReader(cfg))
	req.Header.Set("Content-Type", "application/octet-stream")
	if resp, err = http.DefaultClient.Do(req); err != nil || resp.StatusCode != 201 {
		t.Fatalf("blob: %v %v", resp, err)
	}
	resp.Body.Close()
	man, _ := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
		"config": map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": cd, "size": len(cfg)}, "layers": []any{}})
	ms := sha256.Sum256(man)
	for _, tag := range tags {
		req, _ := http.NewRequest("PUT", base+"/v2/"+repo+"/manifests/"+tag, bytes.NewReader(man))
		req.Header.Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
		if resp, err = http.DefaultClient.Do(req); err != nil || resp.StatusCode != 201 {
			t.Fatalf("manifest: %v %v", resp, err)
		}
		resp.Body.Close()
	}
	return "sha256:" + hex.EncodeToString(ms[:])
}

// TestArtifactRepositories registers a container repository for delivery, imports a tag as an
// artifact with the digest the registry reported, and runs retention on a real registry: a
// released image, a protected tag and an image in use are kept; the rest is deleted through
// the change pipeline (CAP-DEL-005).
func TestArtifactRepositories(t *testing.T) {
	base := os.Getenv("AETHER_TEST_REGISTRY2")
	if base == "" {
		t.Skip("AETHER_TEST_REGISTRY2 not set (scripts/test-targets.sh registry2)")
	}
	repo := fmt.Sprintf("shop/api%d", time.Now().UnixNano()%1e6)
	released := pushImage(t, base, repo, "v1.0.0")
	latest := pushImage(t, base, repo, "v1.1.0", "latest")
	pr12 := pushImage(t, base, repo, "pr-12")
	pr13 := pushImage(t, base, repo, "pr-13", "pr-13-retry")

	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	org := "acme"
	o := "/api/v1/orgs/" + org
	m := func(v any) map[string]any { return v.(map[string]any) }
	list := func(v any) []any { return v.([]any) }
	conn := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "registry", "provider": "oci_registry", "discover": true,
		"config": map[string]any{"url": base, "allow_http": true, "repositories": []string{repo}}}, 201)["connection"])["id"].(string)
	e.drive(func() bool {
		return m(e.do("GET", o+"/connections/"+conn, tok, nil, 200)["connection"])["status"] == "connected"
	})
	sim := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "sim", "provider": "simulated"}, 201)["connection"])["id"].(string)

	e.do("POST", o+"/artifact-repositories", tok, map[string]any{"name": "shop-api", "connection_id": sim, "repository": repo}, 400) // not a registry
	e.do("POST", o+"/artifact-repositories", tok, map[string]any{"name": "shop-api", "connection_id": conn, "repository": "Bad Repo"}, 400)
	ar := e.do("POST", o+"/artifact-repositories", tok, map[string]any{"name": "shop-api", "connection_id": conn, "repository": repo, "protect_tags": []string{"latest"}}, 201)
	e.do("POST", o+"/artifact-repositories", tok, map[string]any{"name": "shop-api-2", "connection_id": conn, "repository": repo}, 409)
	p := o + "/artifact-repositories/" + ar["id"].(string)
	v := e.do("GET", p, tok, nil, 200)
	if len(list(v["images"])) != 4 || v["observed_at"] == nil {
		t.Fatalf("view: %v", v)
	}

	// Import: the digest comes from the registry, not from the caller.
	e.do("POST", p+"/import", tok, map[string]any{"tag": "v9.9.9"}, 404)
	a := e.do("POST", p+"/import", tok, map[string]any{"tag": "v1.0.0"}, 201)
	if a["digest"] != released || !strings.HasSuffix(a["name"].(string), repo+":v1.0.0") {
		t.Fatalf("import: %v", a)
	}
	svc := m(e.do("POST", o+"/ops/services", tok, map[string]any{"name": "shop-api", "title": "Shop API", "tier": 2}, 201)["service"])["id"].(string)
	e.do("POST", o+"/releases", tok, map[string]any{"service_id": svc, "version": "1.0.0", "artifact_ids": []string{a["id"].(string)}}, 201)
	// pr-12 is in use: an inventory entity's observed state names its digest.
	db := e.srv.DB.Pool
	var tenant string
	if err := db.QueryRow(t.Context(), `SELECT id::text FROM organizations WHERE slug=$1`, org).Scan(&tenant); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(t.Context(), `INSERT INTO entities (id, tenant_id, cell_id, connection_id, type, name, provider, provider_ref, observed_state, attrs, state_hash, first_seen, last_seen)
		SELECT gen_random_uuid(), $1, cell_id, $2, 'k8s.deployment', 'preview-12', 'simulated', 'sim://preview-12', jsonb_build_object('image', $3::text), '{}', 'test', now(), now()
		FROM organizations WHERE id=$1`, tenant, sim, repo+"@"+pr12); err != nil {
		t.Fatal(err)
	}

	plan := e.do("GET", p+"/retention", tok, nil, 200)
	kept := map[string]string{}
	for _, k := range list(plan["kept"]) {
		kept[m(k)["digest"].(string)] = fmt.Sprint(m(k)["protected_by"])
	}
	if len(kept) != 3 || !strings.Contains(kept[released], "release 1.0.0") || !strings.Contains(kept[latest], "tag latest matches latest") ||
		!strings.Contains(kept[pr12], "running in k8s.deployment:preview-12") {
		t.Fatalf("kept: %v", kept)
	}
	del := list(plan["delete"])
	if len(del) != 1 || m(del[0])["digest"] != pr13 || fmt.Sprint(m(del[0])["tags"]) != "[pr-13 pr-13-retry]" {
		t.Fatalf("delete: %v", del)
	}

	applied := e.do("POST", p+"/retention", tok, nil, 202)
	cid := m(list(applied["delete"])[0])["change_id"].(string)
	got := e.waitTerminal(tok, org, cid)
	if got["status"] == "awaiting_approval" {
		e.do("POST", o+"/members", tok, map[string]any{"email": "appr-ar@example.test", "display_name": "A", "role": "admin", "password": "long-enough-password"}, 201)
		appr := e.login("appr-ar@example.test", "long-enough-password")
		e.do("POST", o+"/changes/"+cid+"/approve", appr, map[string]any{"comment": "retention"}, 200)
		got = e.waitTerminal(tok, org, cid)
	}
	if got["status"] != "succeeded" {
		t.Fatalf("delete change: %v", got)
	}
	if !strings.Contains(fmt.Sprint(got), "pr-13-retry") {
		t.Fatalf("plan should list the tags that disappear: %v", got)
	}
	for d, want := range map[string]int{pr13: 404, released: 200, latest: 200, pr12: 200} {
		req, _ := http.NewRequest("HEAD", base+"/v2/"+repo+"/manifests/"+d, nil)
		req.Header.Set("Accept", "application/vnd.oci.image.manifest.v1+json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("%s: %d, want %d", d, resp.StatusCode, want)
		}
	}
}
