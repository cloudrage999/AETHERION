package api_test

import (
	"bytes"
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

// pushTestImage pushes a minimal OCI image to a registry and returns its manifest digest.
func pushTestImage(t *testing.T, base, repo, tag, content string) string {
	t.Helper()
	blob := func(b []byte) string {
		s := sha256.Sum256(b)
		d := "sha256:" + hex.EncodeToString(s[:])
		resp, err := http.Post(base+"/v2/"+repo+"/blobs/uploads/", "", nil)
		if err != nil || resp.StatusCode != 202 {
			t.Fatalf("start upload: %v %v", resp, err)
		}
		resp.Body.Close()
		loc := resp.Header.Get("Location")
		if strings.HasPrefix(loc, "/") {
			loc = base + loc
		}
		sep := "?"
		if strings.Contains(loc, "?") {
			sep = "&"
		}
		req, _ := http.NewRequest("PUT", loc+sep+"digest="+d, bytes.NewReader(b))
		if resp, err = http.DefaultClient.Do(req); err != nil || resp.StatusCode != 201 {
			t.Fatalf("put blob: %v %v", resp, err)
		}
		resp.Body.Close()
		return d
	}
	cfg := []byte(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}`)
	m, _ := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
		"config": map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": blob(cfg), "size": len(cfg)},
		"layers": []any{map[string]any{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": blob([]byte(content)), "size": len(content)}}})
	req, _ := http.NewRequest("PUT", base+"/v2/"+repo+"/manifests/"+tag, bytes.NewReader(m))
	req.Header.Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 201 {
		t.Fatalf("put manifest: %v %v", resp, err)
	}
	resp.Body.Close()
	s := sha256.Sum256(m)
	return "sha256:" + hex.EncodeToString(s[:])
}

// TestRegistryMigration moves two repositories between two real registry:2 servers through
// the API: repeatable sync passes in a worker, verification, a tag that moves on the source
// blocking cutover until synced again, and a two-person cutover with evidence (CAP-MIG-026).
func TestRegistryMigration(t *testing.T) {
	a, b := os.Getenv("AETHER_TEST_REGISTRY"), os.Getenv("AETHER_TEST_REGISTRY2")
	if a == "" || b == "" {
		t.Skip("registries not configured (scripts/test-targets.sh observability, registry2)")
	}
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	id := fmt.Sprint(time.Now().UnixNano() % 1e9)
	api, web := "mig"+id+"/api", "mig"+id+"/web"
	pushTestImage(t, a, api, "1.0", "api-1.0")
	pushTestImage(t, a, api, "1.1", "api-1.1")
	pushTestImage(t, a, web, "latest", "web-latest")

	conn := func(name, url string) string {
		return m(e.do("POST", o+"/connections", tok, map[string]any{"name": name, "provider": "oci_registry",
			"config": map[string]any{"url": url, "allow_http": true, "repositories": []string{api, web}}}, 201)["connection"])["id"].(string)
	}
	old, nw := conn("old-registry", a), conn("new-registry", b)
	base := map[string]any{"name": "registry move", "source_connection_id": old, "target_connection_id": nw, "repositories": []string{api, web}, "target_prefix": "moved"}
	e.do("POST", o+"/registry-migrations", tok, merge(base, map[string]any{"repositories": []string{"Bad Repo"}}), 400)
	e.do("POST", o+"/registry-migrations", tok, merge(base, map[string]any{"target_connection_id": old, "target_prefix": ""}), 400)
	mig := e.do("POST", o+"/registry-migrations", tok, base, 201)
	path := o + "/registry-migrations/" + mig["id"].(string)
	e.do("POST", path+"/verify", tok, nil, 409) // nothing synced yet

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
	cur := wait("synced")
	sr := m(cur["sync_result"])
	if m(sr["counts"])["copied"] != float64(3) || sr["ok"] != true {
		t.Fatalf("first sync: %v", sr)
	}
	e.do("POST", path+"/verify", tok, nil, 202)
	cur = wait("verified")
	if v := m(cur["verification"]); m(v["counts"])["match"] != float64(3) || v["ok"] != true {
		t.Fatalf("verification: %v", v)
	}

	// The source keeps changing: a moved tag fails verification and blocks cutover.
	web2 := pushTestImage(t, a, web, "latest", "web-latest-2")
	e.do("POST", path+"/verify", tok, nil, 202)
	cur = wait("synced")
	if v := m(cur["verification"]); m(v["counts"])["mismatch"] != float64(1) || v["ok"] != false {
		t.Fatalf("verification after a move: %v", v)
	}
	e.do("POST", path+"/cutover", tok, map[string]any{"reason": "switch pulls"}, 409)

	// A second pass copies only what changed.
	e.do("POST", path+"/sync", tok, nil, 202)
	cur = wait("synced")
	if c := m(m(cur["sync_result"])["counts"]); c["copied"] != float64(1) || c["unchanged"] != float64(2) || cur["pass"] != float64(2) {
		t.Fatalf("second sync: %v", cur["sync_result"])
	}
	e.do("POST", path+"/verify", tok, nil, 202)
	wait("verified")

	// Cutover: requested by one person, decided by another; evidence lists every tag.
	e.do("POST", path+"/cutover", tok, map[string]any{}, 400)
	e.do("POST", path+"/cutover", tok, map[string]any{"reason": "switch pulls"}, 200)
	e.do("POST", path+"/cutover/decision", tok, map[string]any{"approve": true}, 403)
	e.do("POST", o+"/members", tok, map[string]any{"email": "rhea@example.test", "display_name": "Rhea", "role": "approver", "password": "rhea-long-password"}, 201)
	rhea := e.login("rhea@example.test", "rhea-long-password")
	e.do("POST", path+"/sync", tok, nil, 409)
	done := e.do("POST", path+"/cutover/decision", rhea, map[string]any{"approve": true, "note": "pulled from the new registry"}, 200)
	if done["status"] != "cut_over" || done["evidence_id"] == nil {
		t.Fatalf("cutover: %v", done)
	}
	if len(e.do("GET", o+"/registry-migrations", tok, nil, 200)["items"].([]any)) != 1 {
		t.Fatal("list")
	}
	// The target serves the moved repositories with the source's digests.
	req, _ := http.NewRequest("HEAD", b+"/v2/moved/"+web+"/manifests/latest", nil)
	req.Header.Set("Accept", "application/vnd.oci.image.manifest.v1+json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 200 || resp.Header.Get("Docker-Content-Digest") != web2 {
		t.Fatalf("target manifest: %v %v", resp, err)
	}
	resp.Body.Close()
}
