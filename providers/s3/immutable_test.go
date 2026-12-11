package s3

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

// TestLiveObjectLock writes a governance-locked version to a lock-enabled bucket and proves
// the store itself refuses to delete it (CAP-BDR-003), that an unlocked bucket is refused
// rather than silently written unlocked, and that a body whose digest is wrong is rejected.
func TestLiveObjectLock(t *testing.T) {
	p := New()
	ep := providertest.Env(t, "AETHER_TEST_S3", "scripts/test-targets.sh data")
	secret := `{"access_key":"` + providertest.Env(t, "AETHER_TEST_S3_KEY", "") + `","secret_key":"` + providertest.Env(t, "AETHER_TEST_S3_SECRET", "") + `"}`
	conn := provider.Connection{ID: "s3", Config: map[string]any{"endpoint": ep}, Secret: secret}
	ctx := context.Background()
	stamp := time.Now().UTC().Format("150405")
	locked, plain := "aeth-lock-"+stamp, "aeth-plain-"+stamp
	pl, _ := providertest.Cycle(t, p, conn, "s3.create_bucket", map[string]any{"bucket": locked, "object_lock": true}, provider.Verified)
	if len(pl.Warnings) == 0 {
		t.Fatalf("object lock plan must warn: %+v", pl)
	}
	providertest.Cycle(t, p, conn, "s3.create_bucket", map[string]any{"bucket": plain}, provider.Verified)

	body := []byte("encrypted backup artifact stand-in")
	sh, m5 := sha256.Sum256(body), md5.Sum(body)
	shaHex, md5Hex := hex.EncodeToString(sh[:]), hex.EncodeToString(m5[:])
	until := time.Now().Add(2 * time.Minute).UTC().Truncate(time.Second)
	lock := provider.ObjectLock{Mode: provider.LockGovernance, RetainUntil: until}

	if _, err := p.PutImmutable(ctx, conn, plain+"/a.aeb", bytes.NewReader(body), int64(len(body)), shaHex, md5Hex, lock); err == nil {
		t.Fatal("a bucket without object lock must be refused, not written unlocked")
	}
	wrong := md5.Sum([]byte("other"))
	if _, err := p.PutImmutable(ctx, conn, locked+"/bad.aeb", bytes.NewReader(body), int64(len(body)), shaHex, hex.EncodeToString(wrong[:]), lock); err == nil {
		t.Fatal("a body that does not match its Content-MD5 must be rejected")
	}

	o, err := p.PutImmutable(ctx, conn, locked+"/b/1.aeb", bytes.NewReader(body), int64(len(body)), shaHex, md5Hex, lock)
	if err != nil {
		t.Fatal(err)
	}
	if o.VersionID == "" || o.Size != int64(len(body)) || o.Mode != provider.LockGovernance || !o.RetainUntil.Equal(until) {
		t.Fatalf("stored version: %+v (want retain until %s)", o, until)
	}
	rc, err := p.OpenVersion(ctx, conn, locked+"/b/1.aeb", o.VersionID)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(rc)
	rc.Close()
	if !bytes.Equal(got, body) {
		t.Fatal("read back differs")
	}

	// The store refuses to delete the locked version.
	c, _ := newClient(conn)
	req, _ := http.NewRequest("DELETE", c.url(locked, nil)+"/b/1.aeb?versionId="+url.QueryEscape(o.VersionID), nil)
	signPayload(req, unsignedPayload, c.access, c.secret, c.region, time.Now())
	resp, err := c.http.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("deleting a locked version answered %d, want 403", resp.StatusCode)
	}
	if again, err := p.StatVersion(ctx, conn, locked+"/b/1.aeb", o.VersionID); err != nil || again.Mode != provider.LockGovernance {
		t.Fatalf("version after refused delete: %+v %v", again, err)
	}
	if _, err := p.StatVersion(ctx, conn, locked+"/b/1.aeb", "nope"); provider.Normalize(err).Code != provider.CodeNotFound {
		t.Fatalf("unknown version: %v", err)
	}
}
