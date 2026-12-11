package s3

import (
	"bytes"
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

// The signing key derivation example from the AWS SigV4 documentation.
func TestSigningKey(t *testing.T) {
	k := hmacSHA256([]byte("AWS4wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"), "20120215")
	k = hmacSHA256(k, "us-east-1")
	k = hmacSHA256(k, "iam")
	k = hmacSHA256(k, "aws4_request")
	if got := sha256Hex(nil); got != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Fatal(got)
	}
	const want = "f4780e2d9f65fa895f9c67b32ce1baf0b0d8a43505a000a1a9e090d414db404d"
	if got := sprintHex(k); got != want {
		t.Fatalf("signing key %s, want %s", got, want)
	}
	if uriEncode("a b/c~", true) != "a%20b/c~" {
		t.Fatal(uriEncode("a b/c~", true))
	}
}

func sprintHex(b []byte) string {
	const h = "0123456789abcdef"
	out := make([]byte, 0, len(b)*2)
	for _, c := range b {
		out = append(out, h[c>>4], h[c&15])
	}
	return string(out)
}

func TestLiveS3(t *testing.T) {
	p := New()
	providertest.Describe(t, p)
	ep := providertest.Env(t, "AETHER_TEST_S3", "scripts/test-targets.sh data")
	secret := `{"access_key":"` + providertest.Env(t, "AETHER_TEST_S3_KEY", "") + `","secret_key":"` + providertest.Env(t, "AETHER_TEST_S3_SECRET", "") + `"}`
	conn := provider.Connection{ID: "s3", Config: map[string]any{"endpoint": ep}, Secret: secret}
	ctx := context.Background()
	for i := 0; ; i++ {
		if err := p.Health(ctx, conn); err == nil {
			break
		} else if i > 30 {
			t.Fatalf("health: %v", err)
		}
		time.Sleep(time.Second)
	}
	bad := conn
	bad.Secret = `{"access_key":"aethtestkey","secret_key":"wrong"}`
	if err := p.Health(ctx, bad); provider.Normalize(err).Code != provider.CodeAuth {
		t.Fatalf("a wrong secret key must be an auth failure: %v", err)
	}
	bucket := "aeth-" + time.Now().UTC().Format("150405")
	providertest.Refused(t, p, conn, "s3.create_bucket", map[string]any{"bucket": "Bad_Name"})
	pl, _ := providertest.Cycle(t, p, conn, "s3.create_bucket", map[string]any{"bucket": bucket}, provider.Verified)
	if pl.Changes[0].Action != "create" {
		t.Fatalf("create: %+v", pl)
	}
	if pl := providertest.Plan(t, p, conn, "s3.create_bucket", map[string]any{"bucket": bucket}); !pl.Noop {
		t.Fatal("existing bucket is a noop")
	}
	pl, _ = providertest.Cycle(t, p, conn, "s3.set_versioning", map[string]any{"bucket": bucket, "status": "Enabled"}, provider.Verified)
	if pl.Facts["previous"] != "Unversioned" || len(pl.Warnings) == 0 {
		t.Fatalf("versioning plan: %+v", pl)
	}
	// An object makes the bucket non-empty: deletion is refused.
	c, _ := newClient(conn)
	body := []byte("hello")
	req, _ := http.NewRequest("PUT", c.url(bucket, nil)+"/greeting.txt", bytes.NewReader(body))
	sign(req, body, c.access, c.secret, c.region, time.Now())
	resp, err := c.http.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("put object: %v %v", resp, err)
	}
	resp.Body.Close()
	obs, n := providertest.Discover(t, p, conn)
	if n["s3.bucket"] < 1 {
		t.Fatalf("discovered: %v", n)
	}
	for _, e := range obs.Entities {
		if e.Name == bucket && (e.ObservedState["objects"] != 1 || e.Attrs["versioning"] != "Enabled") {
			t.Fatalf("bucket: %+v", e)
		}
	}
	providertest.Refused(t, p, conn, "s3.delete_bucket", map[string]any{"bucket": bucket})
	req, _ = http.NewRequest("DELETE", c.url(bucket, nil)+"/greeting.txt", nil)
	sign(req, nil, c.access, c.secret, c.region, time.Now())
	if resp, err := c.http.Do(req); err == nil {
		resp.Body.Close()
	}
	providertest.Cycle(t, p, conn, "s3.set_versioning", map[string]any{"bucket": bucket, "status": "Suspended"}, provider.Verified)
}
