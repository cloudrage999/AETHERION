package api_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"testing"
	"time"
)

func giteaAPI(t *testing.T, base, token, method, path string, body any, want int) map[string]any {
	t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest(method, base+"/api/v1"+path, bytes.NewReader(b))
	req.Header.Set("Authorization", "token "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out := map[string]any{}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if resp.StatusCode != want {
		t.Fatalf("%s %s: %d %v", method, path, resp.StatusCode, out)
	}
	return out
}

// TestGitMigration moves two private repositories between two real Gitea 1.22 servers
// through the API: mirror passes in a worker, verification, a push on the source blocking
// cutover until synced again, and a two-person cutover with evidence (CAP-MIG-025).
func TestGitMigration(t *testing.T) {
	a, b := os.Getenv("AETHER_TEST_GITEA_A"), os.Getenv("AETHER_TEST_GITEA_B")
	ta, tb := os.Getenv("AETHER_TEST_GITEA_A_TOKEN"), os.Getenv("AETHER_TEST_GITEA_B_TOKEN")
	if a == "" || b == "" {
		t.Skip("Gitea servers not configured (scripts/test-targets.sh git)")
	}
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	id := fmt.Sprint(time.Now().UnixNano() % 1e8)
	api, web := "api"+id, "web"+id
	for _, n := range []string{api, web} {
		giteaAPI(t, a, ta, "POST", "/user/repos", map[string]any{"name": n, "auto_init": true, "default_branch": "main", "private": true}, 201)
		giteaAPI(t, a, ta, "POST", "/repos/aeth/"+n+"/tags", map[string]any{"tag_name": "v1", "target": "main"}, 201)
	}
	giteaAPI(t, a, ta, "POST", "/repos/aeth/"+api+"/branches", map[string]any{"new_branch_name": "develop", "old_branch_name": "main"}, 201)

	conn := func(name, url, token string) string {
		ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": name + "-token", "value": token}, 201)["ref"].(string)
		return m(e.do("POST", o+"/connections", tok, map[string]any{"name": name, "provider": "git", "secret_ref": ref,
			"config": map[string]any{"url": url, "user": "aeth", "allow_http": true, "repositories": []string{"aeth/" + api}}}, 201)["connection"])["id"].(string)
	}
	old, nw := conn("old-git", a, ta), conn("new-git", b, tb)
	reg := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "a-registry", "provider": "oci_registry",
		"config": map[string]any{"url": "http://127.0.0.1:5000", "allow_http": true}}, 201)["connection"])["id"].(string)
	base := map[string]any{"name": "move code", "source_connection_id": old, "target_connection_id": nw, "repositories": []string{"aeth/" + api, "aeth/" + web}, "target_prefix": "aeth"}
	e.do("POST", o+"/git-migrations", tok, merge(base, map[string]any{"repositories": []string{}}), 400)
	e.do("POST", o+"/git-migrations", tok, merge(base, map[string]any{"repositories": []string{"aeth/../x"}}), 400)
	e.do("POST", o+"/git-migrations", tok, merge(base, map[string]any{"target_connection_id": reg}), 400)
	mig := e.do("POST", o+"/git-migrations", tok, base, 201)
	if mig["kind"] != "git" {
		t.Fatalf("kind: %v", mig)
	}
	path := o + "/git-migrations/" + mig["id"].(string)
	e.do("GET", o+"/registry-migrations/"+mig["id"].(string), tok, nil, 404) // other kind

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
	if sr := m(cur["sync_result"]); m(sr["counts"])["copied"] != float64(5) || sr["ok"] != true {
		t.Fatalf("first sync: %v", sr)
	}
	e.do("POST", path+"/verify", tok, nil, 202)
	if v := m(wait("verified")["verification"]); m(v["counts"])["match"] != float64(5) {
		t.Fatalf("verification: %v", v)
	}

	// Someone pushes to the source: verification fails and cutover waits for another pass.
	giteaAPI(t, a, ta, "POST", "/repos/aeth/"+web+"/contents/late.txt", map[string]any{"content": base64.StdEncoding.EncodeToString([]byte("late")), "message": "late", "branch": "main"}, 201)
	e.do("POST", path+"/verify", tok, nil, 202)
	if v := m(wait("synced")["verification"]); m(v["counts"])["mismatch"] != float64(1) {
		t.Fatalf("verification after a push: %v", v)
	}
	e.do("POST", path+"/cutover", tok, map[string]any{"reason": "move"}, 409)
	e.do("POST", path+"/sync", tok, nil, 202)
	if c := m(m(wait("synced")["sync_result"])["counts"]); c["copied"] != float64(1) || c["unchanged"] != float64(4) {
		t.Fatalf("second sync: %v", c)
	}
	e.do("POST", path+"/verify", tok, nil, 202)
	wait("verified")

	e.do("POST", path+"/cutover", tok, map[string]any{"reason": "move to the new forge"}, 200)
	e.do("POST", path+"/cutover/decision", tok, map[string]any{"approve": true}, 403)
	e.do("POST", o+"/members", tok, map[string]any{"email": "gus@example.test", "display_name": "Gus", "role": "approver", "password": "gus-long-password"}, 201)
	gus := e.login("gus@example.test", "gus-long-password")
	done := e.do("POST", path+"/cutover/decision", gus, map[string]any{"approve": true, "note": "CI points at the new forge"}, 200)
	if done["status"] != "cut_over" || done["evidence_id"] == nil {
		t.Fatalf("cutover: %v", done)
	}
	// The target serves the code: the branch the source had is there, privately.
	giteaAPI(t, b, tb, "GET", "/repos/aeth/"+api+"/branches/develop", nil, 200)
	if items := e.do("GET", o+"/git-migrations", tok, nil, 200)["items"].([]any); len(items) != 1 {
		t.Fatalf("list: %v", items)
	}
}
