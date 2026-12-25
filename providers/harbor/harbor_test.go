package harbor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

func TestParse(t *testing.T) {
	for _, params := range []map[string]any{{"name": "Bad"}, {"name": "ok", "severity": "urgent"}, {"name": "ok", "storage_limit_gb": 0}} {
		if _, err := parse(provider.ChangeRequest{Operation: "harbor.create_project", Params: params}); err == nil {
			t.Fatalf("accepted %v", params)
		}
	}
	if _, err := parse(provider.ChangeRequest{Operation: "harbor.set_project_policy", Params: map[string]any{"name": "ok"}}); err == nil {
		t.Fatal("empty policy change accepted")
	}
}

// pushImage pushes a one-layer image through Harbor's registry with the token flow, so the
// project holds a real repository and artifact.
func pushImage(t *testing.T, base, user, pass, repo, tag string) {
	t.Helper()
	tok := func() string {
		u := base + "/service/token?service=harbor-registry&scope=" + url.QueryEscape("repository:"+repo+":push,pull")
		req, _ := http.NewRequest("GET", u, nil)
		req.SetBasicAuth(user, pass)
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("token: %v %v", resp, err)
		}
		defer resp.Body.Close()
		var out struct {
			Token string `json:"token"`
		}
		json.NewDecoder(resp.Body).Decode(&out)
		return out.Token
	}()
	do := func(method, u string, body []byte, ctype string, want int) *http.Response {
		if !strings.HasPrefix(u, "http") {
			u = base + u
		}
		req, _ := http.NewRequest(method, u, bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		if ctype != "" {
			req.Header.Set("Content-Type", ctype)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode != want {
			t.Fatalf("%s %s: %v %v", method, u, resp, err)
		}
		return resp
	}
	blob := func(b []byte) string {
		d := sha256.Sum256(b)
		digest := "sha256:" + hex.EncodeToString(d[:])
		loc := do("POST", "/v2/"+repo+"/blobs/uploads/", nil, "", 202).Header.Get("Location")
		if !strings.HasPrefix(loc, "http") {
			loc = base + loc
		}
		// Harbor answers with its external URL; send the upload to the base actually used.
		if lu, err := url.Parse(loc); err == nil {
			bu, _ := url.Parse(base)
			lu.Scheme, lu.Host = bu.Scheme, bu.Host
			loc = lu.String()
		}
		sep := "?"
		if strings.Contains(loc, "?") {
			sep = "&"
		}
		do("PUT", loc+sep+"digest="+digest, b, "application/octet-stream", 201)
		return digest
	}
	layer := []byte("layer " + tag)
	cfg := []byte(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":["sha256:` + strings.Repeat("0", 64) + `"]}}`)
	ld, cd := blob(layer), blob(cfg)
	m, _ := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
		"config": map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": cd, "size": len(cfg)},
		"layers": []any{map[string]any{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": ld, "size": len(layer)}}})
	do("PUT", "/v2/"+repo+"/manifests/"+tag, m, "application/vnd.oci.image.manifest.v1+json", 201)
}

// TestLiveHarbor runs against Harbor 2.12.2: a project created with policies and a quota,
// an image pushed into it and discovered with its tag, a policy change with the previous
// values in the plan, refusal to delete a project that holds a repository, and deletion
// once it is empty.
func TestLiveHarbor(t *testing.T) {
	p := New()
	providertest.Describe(t, p)
	base := providertest.Env(t, "AETHER_TEST_HARBOR", "scripts/test-targets.sh harbor")
	pass := os.Getenv("AETHER_TEST_HARBOR_PASSWORD")
	conn := provider.Connection{ID: "harbor", Secret: pass, Config: map[string]any{"url": base, "user": "admin", "allow_http": true}}
	ctx := context.Background()
	if err := p.Health(ctx, conn); err != nil {
		t.Fatal(err)
	}
	if err := p.Health(ctx, provider.Connection{ID: "x", Secret: "wrong", Config: conn.Config}); err == nil {
		t.Fatal("wrong password is healthy")
	}
	name := fmt.Sprintf("aeth-%d", time.Now().UnixNano()%1e6)
	c, _ := client(conn)
	t.Cleanup(func() {
		c.Do(context.Background(), "DELETE", api+"/projects/"+name+"/repositories/app", nil, nil)
		c.Do(context.Background(), "DELETE", api+"/projects/"+name, nil, nil)
	})
	providertest.Refused(t, p, conn, "harbor.set_project_policy", map[string]any{"name": name, "public": true}) // not there yet
	providertest.Cycle(t, p, conn, "harbor.create_project", map[string]any{"name": name, "public": false, "auto_scan": true, "severity": "high", "prevent_vulnerable": true, "storage_limit_gb": 5}, provider.Verified)
	if pl := providertest.Plan(t, p, conn, "harbor.create_project", map[string]any{"name": name, "public": false, "storage_limit_gb": 5}); !pl.Noop {
		t.Fatal("same settings are a noop")
	}
	providertest.Refused(t, p, conn, "harbor.create_project", map[string]any{"name": name, "public": true})
	pushImage(t, base, "admin", pass, name+"/app", "v1")
	pl, _ := providertest.Cycle(t, p, conn, "harbor.set_project_policy", map[string]any{"name": name, "public": true, "storage_limit_gb": 10}, provider.Verified)
	if prev := pl.Facts["previous"].(map[string]any); prev["public"] != false || prev["storage_limit_gb"] != float64(5) || len(pl.Warnings) != 1 {
		t.Fatalf("plan: %+v", pl)
	}
	obs, n := providertest.Discover(t, p, conn)
	if n["harbor.registry"] != 1 || n["harbor.project"] < 1 || n["harbor.repository"] < 1 {
		t.Fatalf("discovered %v", n)
	}
	var found bool
	for _, e := range obs.Entities {
		switch {
		case e.Type == "harbor.project" && e.Name == name:
			if e.Attrs["public"] != true || e.Attrs["auto_scan"] != true || e.ObservedState["storage_limit_gb"] != float64(10) || e.ObservedState["repo_count"] != 1 {
				t.Fatalf("project: %+v", e)
			}
		case e.Type == "harbor.repository" && e.Name == name+"/app":
			arts := e.Attrs["artifacts"].([]map[string]any)
			found = len(arts) == 1 && fmt.Sprint(arts[0]["tags"]) == "[v1]" && strings.HasPrefix(arts[0]["digest"].(string), "sha256:")
		}
	}
	if !found {
		t.Fatal("pushed artifact not discovered")
	}
	providertest.Refused(t, p, conn, "harbor.delete_project", map[string]any{"name": name}) // holds a repository
	if code, err := c.Do(ctx, "DELETE", api+"/projects/"+name+"/repositories/app", nil, nil); err != nil || code != 200 {
		t.Fatalf("delete repository: %d %v", code, err)
	}
	providertest.Cycle(t, p, conn, "harbor.delete_project", map[string]any{"name": name}, provider.Verified)
}
