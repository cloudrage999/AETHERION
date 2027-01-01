package offline

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func keys(t *testing.T) (ed25519.PrivateKey, ed25519.PublicKey) {
	privPEM, pubPEM, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	priv, err := ParsePrivateKey(privPEM)
	if err != nil {
		t.Fatal(err)
	}
	pubs, err := ParsePublicKeys(pubPEM)
	if err != nil {
		t.Fatal(err)
	}
	return priv, pubs[0]
}

func write(t *testing.T, dir, name, body string) string {
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func build(t *testing.T, o BuildOptions) []byte {
	var b bytes.Buffer
	if _, err := Build(&b, o); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// rewrite copies a bundle tar, letting edit change entries; extra entries can be appended.
func rewrite(t *testing.T, in []byte, edit func(h *tar.Header, b []byte) []byte, extra ...[2]string) []byte {
	var out bytes.Buffer
	tr, tw := tar.NewReader(bytes.NewReader(in)), tar.NewWriter(&out)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		b, _ := io.ReadAll(tr)
		if b = edit(h, b); b == nil {
			continue
		}
		h.Size = int64(len(b))
		_ = tw.WriteHeader(h)
		_, _ = tw.Write(b)
	}
	for _, e := range extra {
		_ = tw.WriteHeader(&tar.Header{Name: e[0], Size: int64(len(e[1])), Mode: 0o644})
		_, _ = tw.Write([]byte(e[1]))
	}
	tw.Close()
	return out.Bytes()
}

func TestVerifyRejects(t *testing.T) {
	dir := t.TempDir()
	priv, pub := keys(t)
	_, other := keys(t)
	opts := BuildOptions{Version: "1.4.0", MinFromVersion: "1.2.0", Key: priv, Files: []Input{
		{Src: write(t, dir, "aetherd", "#!/bin/sh\necho aetherd 1.4.0\n"), Path: "bin/aetherd", Kind: "binary"},
		{Src: write(t, dir, "chart.tgz", "chart bytes"), Path: "charts/aetherion-1.4.0.tgz", Kind: "chart"}}}
	good := build(t, opts)
	ok := Policy{Trusted: []ed25519.PublicKey{other, pub}, Installed: "1.3.2"}
	if v, err := Verify(bytes.NewReader(good), ok, nil); err != nil || v.Manifest.Version != "1.4.0" || v.KeyID != KeyID(pub) {
		t.Fatalf("good bundle: %v %+v", err, v)
	}
	cases := map[string]struct {
		b   []byte
		pol Policy
		msg string
	}{
		"untrusted key":  {good, Policy{Trusted: []ed25519.PublicKey{other}}, "not trusted"},
		"downgrade":      {good, Policy{Trusted: ok.Trusted, Installed: "1.5.0"}, "older"},
		"same version":   {good, Policy{Trusted: ok.Trusted, Installed: "1.4.0"}, "already installed"},
		"too old to hop": {good, Policy{Trusted: ok.Trusted, Installed: "1.1.9"}, "needs at least 1.2.0"},
		"payload tampered": {rewrite(t, good, func(h *tar.Header, b []byte) []byte {
			if h.Name == "payload/bin/aetherd" {
				return []byte(strings.Replace(string(b), "1.4.0", "6.6.6", 1))
			}
			return b
		}), ok, "SHA-256"},
		"manifest edited": {rewrite(t, good, func(h *tar.Header, b []byte) []byte {
			if h.Name == "manifest.json" {
				return bytes.Replace(b, []byte(`"1.2.0"`), []byte(`"0.0.1"`), 1)
			}
			return b
		}), ok, "does not verify"},
		"extra entry": {rewrite(t, good, func(_ *tar.Header, b []byte) []byte { return b }, [2]string{"payload/bin/evil", "x"}), ok, "unlisted"},
		"traversal":   {rewrite(t, good, func(_ *tar.Header, b []byte) []byte { return b }, [2]string{"payload/../../etc/cron.d/x", "x"}), ok, "unlisted"},
		"missing file": {rewrite(t, good, func(h *tar.Header, b []byte) []byte {
			if h.Name == "payload/charts/aetherion-1.4.0.tgz" {
				return nil
			}
			return b
		}), ok, "missing"},
		"signature first": {rewrite(t, good, func(h *tar.Header, b []byte) []byte {
			if h.Name == "manifest.json" {
				h.Name = "payload/x"
			}
			return b
		}), ok, "expected manifest.json"},
	}
	for name, c := range cases {
		if _, err := Verify(bytes.NewReader(c.b), c.pol, nil); err == nil || !strings.Contains(err.Error(), c.msg) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := Verify(bytes.NewReader(good), Policy{Trusted: ok.Trusted, Installed: "1.5.0", AllowDowngrade: true}, nil); err != nil {
		t.Fatalf("explicit downgrade: %v", err)
	}
	if c, _ := CompareVersions("1.4.0-rc.1", "1.4.0"); c != -1 {
		t.Fatal("a pre-release must sort before its release")
	}
}

func TestApplyAndRollback(t *testing.T) {
	dir, inst := t.TempDir(), t.TempDir()
	priv, pub := keys(t)
	mk := func(v string) string {
		p := filepath.Join(dir, "b-"+v+".tar")
		_ = os.WriteFile(p, build(t, BuildOptions{Version: v, Key: priv, Files: []Input{{Src: write(t, dir, "aetherd-"+v, "aetherd "+v), Path: "bin/aetherd", Kind: "binary"}}}), 0o644)
		return p
	}
	ctx := context.Background()
	pol := func() Policy { return Policy{Trusted: []ed25519.PublicKey{pub}, Installed: Installed(inst)} }
	if _, err := Apply(ctx, mk("1.0.0"), ApplyOptions{Policy: pol(), Dir: inst}); err != nil {
		t.Fatal(err)
	}
	a, err := Apply(ctx, mk("1.1.0"), ApplyOptions{Policy: pol(), Dir: inst})
	if err != nil || a.Previous != "1.0.0" || Installed(inst) != "1.1.0" {
		t.Fatalf("upgrade: %v %+v", err, a)
	}
	b, _ := os.ReadFile(filepath.Join(inst, "current", "bin", "aetherd"))
	if string(b) != "aetherd 1.1.0" {
		t.Fatalf("current binary: %q", b)
	}
	if fi, _ := os.Stat(filepath.Join(inst, "current", "bin", "aetherd")); fi.Mode().Perm() != 0o755 {
		t.Fatalf("binary mode %v", fi.Mode())
	}
	// The live release can be installed again, for example to repair it.
	_ = os.WriteFile(filepath.Join(inst, "releases", "1.1.0", "bin", "aetherd"), []byte("damaged"), 0o755)
	again := pol()
	again.AllowDowngrade = true
	if _, err := Apply(ctx, mk("1.1.0"), ApplyOptions{Policy: again, Dir: inst}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(inst, "current", "bin", "aetherd")); string(b) != "aetherd 1.1.0" || Installed(inst) != "1.1.0" {
		t.Fatalf("reinstalled binary: %q", b)
	}
	// A tampered bundle changes nothing and leaves no staging behind.
	bad := mk("1.2.0")
	raw, _ := os.ReadFile(bad)
	_ = os.WriteFile(bad, bytes.Replace(raw, []byte("aetherd 1.2.0"), []byte("aetherd 9.9.9"), 1), 0o644)
	if _, err := Apply(ctx, bad, ApplyOptions{Policy: pol(), Dir: inst}); err == nil {
		t.Fatal("tampered bundle applied")
	}
	if Installed(inst) != "1.1.0" {
		t.Fatal("a rejected bundle changed the installation")
	}
	ents, _ := os.ReadDir(filepath.Join(inst, "releases"))
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".") || e.Name() == "1.2.0" {
			t.Fatalf("left behind: %s", e.Name())
		}
	}
	if err := Rollback(inst, "1.0.0"); err != nil || Installed(inst) != "1.0.0" {
		t.Fatalf("rollback: %v", err)
	}
	if err := Rollback(inst, "0.9.0"); err == nil {
		t.Fatal("rollback to a release that is not installed")
	}
}

// TestLiveImagePush exports a real image with docker save, carries it in a bundle, pushes it
// to a registry:2 instance (scripts/test-targets.sh delivery) and pulls it back with docker.
func TestLiveImagePush(t *testing.T) {
	reg := os.Getenv("AETHER_TEST_REGISTRY")
	if reg == "" {
		t.Skip("AETHER_TEST_REGISTRY not set (scripts/test-targets.sh delivery)")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not available")
	}
	const src = "rancher/mirrored-pause:3.6"
	dir, inst := t.TempDir(), t.TempDir()
	img := filepath.Join(dir, "pause.tar")
	if out, err := exec.Command("docker", "save", src, "-o", img).CombinedOutput(); err != nil {
		t.Skipf("docker save %s: %v %s", src, err, out)
	}
	priv, pub := keys(t)
	tag := fmt.Sprintf("t%d", time.Now().UnixNano()%1e9)
	ref := "aetherion-offline/pause:" + tag
	bp := filepath.Join(dir, "bundle.tar")
	f, _ := os.Create(bp)
	m, err := Build(f, BuildOptions{Version: "2.0.0", Key: priv, Images: []ImageInput{{Ref: ref, Src: img}},
		Files: []Input{{Src: write(t, dir, "aeth", "cli"), Path: "bin/aeth", Kind: "binary"}}})
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	a, err := Apply(context.Background(), bp, ApplyOptions{Policy: Policy{Trusted: []ed25519.PublicKey{pub}}, Dir: inst,
		Registry: &Registry{Base: reg, HTTP: &http.Client{Timeout: time.Minute}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(a.Images) != 1 || !strings.HasSuffix(a.Images[0], m.Images[0].Digest) {
		t.Fatalf("pushed: %+v", a)
	}
	host := strings.TrimPrefix(strings.TrimPrefix(reg, "http://"), "https://")
	pulled := host + "/" + ref
	if out, err := exec.Command("docker", "pull", pulled).CombinedOutput(); err != nil {
		t.Fatalf("docker pull %s: %v %s", pulled, err, out)
	}
	out, _ := exec.Command("docker", "image", "inspect", "--format", "{{json .RepoDigests}}", pulled).Output()
	if !strings.Contains(string(out), m.Images[0].Digest) {
		t.Fatalf("pulled image digests %s, signed %s", out, m.Images[0].Digest)
	}
	_ = exec.Command("docker", "rmi", pulled).Run()
}
