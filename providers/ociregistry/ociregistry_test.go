package ociregistry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

func digestOf(b []byte) string { s := sha256.Sum256(b); return "sha256:" + hex.EncodeToString(s[:]) }

// pushBlob uploads a blob with the monolithic POST+PUT flow.
func pushBlob(t *testing.T, base, repo string, b []byte) string {
	t.Helper()
	d := digestOf(b)
	resp, err := http.Post(base+"/v2/"+repo+"/blobs/uploads/", "", nil)
	if err != nil || resp.StatusCode != 202 {
		t.Fatalf("start upload: %v %v", resp, err)
	}
	resp.Body.Close()
	loc := resp.Header.Get("Location")
	if loc[0] == '/' {
		loc = base + loc
	}
	sep := "?"
	if bytes.ContainsRune([]byte(loc), '?') {
		sep = "&"
	}
	req, _ := http.NewRequest("PUT", loc+sep+"digest="+d, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err = http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 201 {
		t.Fatalf("put blob: %v %v", resp, err)
	}
	resp.Body.Close()
	return d
}

// pushImage pushes a minimal OCI image and returns its manifest digest.
func pushImage(t *testing.T, base, repo, tag, content string) string {
	cfg := []byte(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}`)
	layer := []byte(content)
	cd, ld := pushBlob(t, base, repo, cfg), pushBlob(t, base, repo, layer)
	m, _ := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
		"config": map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": cd, "size": len(cfg)},
		"layers": []any{map[string]any{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": ld, "size": len(layer)}}})
	req, _ := http.NewRequest("PUT", base+"/v2/"+repo+"/manifests/"+tag, bytes.NewReader(m))
	req.Header.Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 201 {
		t.Fatalf("put manifest: %v %v", resp, err)
	}
	resp.Body.Close()
	return digestOf(m)
}

func TestConfig(t *testing.T) {
	p := New()
	if err := p.ValidateConfig(map[string]any{"url": "http://r.example"}); err == nil {
		t.Fatal("plain http without allow_http must be refused")
	}
	if err := p.ValidateConfig(map[string]any{"url": "https://u:p@r.example"}); err == nil {
		t.Fatal("credentials in the URL must be refused")
	}
	if err := p.ValidateConfig(map[string]any{"url": "https://r.example"}); err != nil {
		t.Fatal(err)
	}
}

func TestLiveRegistry(t *testing.T) {
	p := New()
	providertest.Describe(t, p)
	base := providertest.Env(t, "AETHER_TEST_REGISTRY", "scripts/test-targets.sh observability")
	conn := provider.Connection{ID: "reg", Config: map[string]any{"url": base, "allow_http": true}}
	ctx := context.Background()
	for i := 0; ; i++ {
		if err := p.Health(ctx, conn); err == nil {
			break
		} else if i > 30 {
			t.Fatalf("health: %v", err)
		}
		time.Sleep(time.Second)
	}
	repo := fmt.Sprintf("aeth/app%d", time.Now().Unix()%100000)
	v1 := pushImage(t, base, repo, "v1", "one")
	v2 := pushImage(t, base, repo, "v2", "two")
	providertest.Refused(t, p, conn, "oci_registry.promote", map[string]any{"repository": repo, "digest": "sha256:" + fmt.Sprintf("%064d", 0), "tag": "prod"})
	providertest.Refused(t, p, conn, "oci_registry.promote", map[string]any{"repository": "Bad Repo", "digest": v1, "tag": "prod"})
	pl, _ := providertest.Cycle(t, p, conn, "oci_registry.promote", map[string]any{"repository": repo, "digest": v1, "tag": "prod"}, provider.Verified)
	if pl.Changes[0].Action != "create" {
		t.Fatalf("plan: %+v", pl)
	}
	pl, _ = providertest.Cycle(t, p, conn, "oci_registry.promote", map[string]any{"repository": repo, "digest": v2, "tag": "prod"}, provider.Verified)
	if pl.Changes[0].Action != "update" || pl.Facts["previous_digest"] != v1 {
		t.Fatalf("promotion plan: %+v", pl)
	}
	if pl := providertest.Plan(t, p, conn, "oci_registry.promote", map[string]any{"repository": repo, "digest": v2, "tag": "prod"}); !pl.Noop {
		t.Fatal("the same digest is a noop")
	}
	obs, n := providertest.Discover(t, p, conn)
	if n["oci.repository"] < 1 {
		t.Fatalf("discovered %v", n)
	}
	for _, e := range obs.Entities {
		if e.Name == repo {
			tags := e.Attrs["tags"].(map[string]any)
			if tags["prod"] != v2 || tags["v1"] != v1 {
				t.Fatalf("tags: %v", tags)
			}
		}
	}
}
