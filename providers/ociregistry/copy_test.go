package ociregistry

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

func putManifest(t *testing.T, base, repo, ref, ctype string, m []byte) string {
	t.Helper()
	req, _ := http.NewRequest("PUT", base+"/v2/"+repo+"/manifests/"+ref, bytes.NewReader(m))
	req.Header.Set("Content-Type", ctype)
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 201 {
		t.Fatalf("put manifest: %v %v", resp, err)
	}
	resp.Body.Close()
	return digestOf(m)
}

// TestLiveRegistryCopy copies a single-platform image with a 12 MiB layer (larger than the
// in-memory response limit, so blobs must stream) and a two-platform image index between two
// real registry:2 servers, then verifies digests and blobs (CAP-MIG-026).
func TestLiveRegistryCopy(t *testing.T) {
	a := providertest.Env(t, "AETHER_TEST_REGISTRY", "scripts/test-targets.sh observability")
	b := providertest.Env(t, "AETHER_TEST_REGISTRY2", "scripts/test-targets.sh registry2")
	ctx := context.Background()
	src, err := Open(provider.Connection{Config: map[string]any{"url": a, "allow_http": true}})
	if err != nil {
		t.Fatal(err)
	}
	dst, err := Open(provider.Connection{Config: map[string]any{"url": b, "allow_http": true}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(provider.Connection{Config: map[string]any{"url": b}}); err == nil {
		t.Fatal("plain http needs allow_http")
	}
	repo := fmt.Sprintf("copy/app%d", time.Now().UnixNano()%1000000)

	big := make([]byte, 12<<20)
	_, _ = rand.Read(big)
	cfg := []byte(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}`)
	cd, ld := pushBlob(t, a, repo, cfg), pushBlob(t, a, repo, big)
	m, _ := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
		"config": map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": cd, "size": len(cfg)},
		"layers": []any{map[string]any{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": ld, "size": len(big)}}})
	single := putManifest(t, a, repo, "big", "application/vnd.oci.image.manifest.v1+json", m)

	amd := pushImage(t, a, repo, "amd64-only", "layer-amd64")
	arm := pushImage(t, a, repo, "arm64-only", "layer-arm64")
	idx, _ := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json", "manifests": []any{
		map[string]any{"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": amd, "size": 1, "platform": map[string]any{"architecture": "amd64", "os": "linux"}},
		map[string]any{"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": arm, "size": 1, "platform": map[string]any{"architecture": "arm64", "os": "linux"}}}})
	multi := putManifest(t, a, repo, "multi", "application/vnd.oci.image.index.v1+json", idx)

	c, err := CopyTag(ctx, src, dst, repo, "big", "mirror/"+repo)
	if err != nil || c.Status != "copied" || c.Digest != single || c.BlobsCopied != 2 || c.BytesCopied < 12<<20 {
		t.Fatalf("copy big: %+v %v", c, err)
	}
	c, err = CopyTag(ctx, src, dst, repo, "multi", "mirror/"+repo)
	if err != nil || c.Status != "copied" || c.Digest != multi || c.Manifests != 3 || c.Blobs != 4 {
		t.Fatalf("copy index: %+v %v", c, err)
	}
	if c, err := CopyTag(ctx, src, dst, repo, "big", "mirror/"+repo); err != nil || c.Status != "unchanged" {
		t.Fatalf("second copy: %+v %v", c, err)
	}
	for _, tag := range []string{"big", "multi"} {
		v, err := VerifyTag(ctx, src, dst, repo, tag, "mirror/"+repo)
		if err != nil || !v.OK || v.SourceDigest != v.TargetDigest {
			t.Fatalf("verify %s: %+v %v", tag, v, err)
		}
	}
	// A tag that moves on the source no longer verifies until it is copied again.
	pushImage(t, a, repo, "big", "moved")
	if v, err := VerifyTag(ctx, src, dst, repo, "big", "mirror/"+repo); err != nil || v.OK || v.TargetDigest != single {
		t.Fatalf("verify after move: %+v %v", v, err)
	}
	tags, err := dst.Tags(ctx, "mirror/"+repo, 100)
	if err != nil || len(tags) != 2 {
		t.Fatalf("target tags: %v %v", tags, err)
	}
	if _, err := CopyTag(ctx, src, dst, repo, "absent", "mirror/"+repo); err == nil {
		t.Fatal("copying a missing tag must fail")
	}
}
