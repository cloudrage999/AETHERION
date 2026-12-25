package pkgsource

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"helm.sh/helm/v3/pkg/chart"
	"helm.sh/helm/v3/pkg/repo"

	"github.com/aetherion/aetherion/pkg/extsdk"
	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

var module = []byte("\x00asm\x01\x00\x00\x00")

func manifest(name, version string) string {
	return fmt.Sprintf("apiVersion: aetherion.io/extension/v1\nname: %s\nversion: %s\nkind: function\ndescription: test\nlicense: Apache-2.0\n", name, version)
}

func bundle(t *testing.T, priv ed25519.PrivateKey, name, version string) (Bundle, []byte) {
	m := manifest(name, version)
	b := Bundle{Manifest: m, Module: base64.StdEncoding.EncodeToString(module), Signature: extsdk.Sign(priv, []byte(m), module, nil), KeyID: "00000000-0000-0000-0000-000000000001"}
	raw, _ := json.Marshal(b)
	return b, raw
}

func checkExtension(t *testing.T, obs *provider.Observation, pkg, version string, pub ed25519.PublicKey) {
	t.Helper()
	want := extsdk.Digest([]byte(manifest(pkg, version)), module, nil)
	for _, e := range obs.Entities {
		if e.Type == "package.extension" && e.Name == pkg+"@"+version {
			if e.Attrs["digest"] != want {
				t.Fatalf("digest %v, want %s", e.Attrs["digest"], want)
			}
			sig, _ := base64.StdEncoding.DecodeString(e.Attrs["signature"].(string))
			if !ed25519.Verify(pub, []byte(want), sig) {
				t.Fatal("signature does not verify over the discovered digest")
			}
			return
		}
	}
	t.Fatalf("extension %s@%s not discovered: %+v", pkg, version, obs.Entities)
}

func TestParseConfig(t *testing.T) {
	for _, c := range []map[string]any{
		{"kind": "npm"}, {"kind": "oci", "url": "http://r"}, {"kind": "oci", "url": "https://u:p@r"},
		{"kind": "oci", "url": "https://r/path"}, {"kind": "gitea", "url": "https://g"}, {"kind": "directory", "path": "rel"},
		{"kind": "gitea", "url": "https://g", "repositories": []any{"../x"}},
	} {
		if _, err := parseConfig(c); err == nil {
			t.Fatalf("accepted %v", c)
		}
	}
}

// TestDirectorySource discovers signed bundles in a worker-allowed directory and refuses
// directories outside the allowlist, including through a symlink.
func TestDirectorySource(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	allowed, other := t.TempDir(), t.TempDir()
	t.Setenv(DirsEnv, allowed)
	_, raw := bundle(t, priv, "acme/greeter", "1.2.0")
	os.WriteFile(filepath.Join(allowed, "greeter"+BundleFileSuffix), raw, 0o644)
	os.WriteFile(filepath.Join(allowed, "broken"+BundleFileSuffix), []byte(`{"module":"bm90IHdhc20="}`), 0o644)
	os.WriteFile(filepath.Join(allowed, "README.md"), []byte("ignored"), 0o644)
	p := New()
	conn := provider.Connection{ID: "dir", Config: map[string]any{"kind": "directory", "path": allowed}}
	obs, n := providertest.Discover(t, p, conn)
	if n["package.extension"] != 1 || len(obs.Warnings) != 1 {
		t.Fatalf("discovered %v warnings %v", n, obs.Warnings)
	}
	checkExtension(t, obs, "acme/greeter", "1.2.0", pub)
	if _, err := p.Discover(context.Background(), provider.Connection{Config: map[string]any{"kind": "directory", "path": other}}); err == nil {
		t.Fatal("directory outside the allowlist was read")
	}
	link := filepath.Join(allowed, "escape")
	os.Symlink(other, link)
	if _, err := p.Discover(context.Background(), provider.Connection{Config: map[string]any{"kind": "directory", "path": link}}); err == nil {
		t.Fatal("symlink out of the allowlist was followed")
	}
}

// TestHelmSource reads a chart repository index written by Helm's own repo package.
func TestHelmSource(t *testing.T) {
	idx := repo.NewIndexFile()
	for _, v := range []string{"1.0.0", "1.1.0"} {
		if err := idx.MustAdd(&chart.Metadata{APIVersion: "v2", Name: "web", Version: v, AppVersion: "2." + v, Description: "web app"}, "web-"+v+".tgz", "https://charts.example/", "sha256:"+strings.Repeat("a", 64)); err != nil {
			t.Fatal(err)
		}
		idx.Entries["web"][len(idx.Entries["web"])-1].Created = time.Now().Add(time.Duration(len(v)) * time.Hour)
	}
	idx.SortEntries()
	dir := t.TempDir()
	if err := idx.WriteFile(filepath.Join(dir, "index.yaml"), 0o644); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.FileServer(http.Dir(dir)))
	defer srv.Close()
	p := New()
	conn := provider.Connection{ID: "helm", Config: map[string]any{"kind": "helm", "url": srv.URL, "allow_http": true}}
	if err := p.Health(context.Background(), conn); err != nil {
		t.Fatal(err)
	}
	obs, n := providertest.Discover(t, p, conn)
	if n["package.helm_chart"] != 1 {
		t.Fatalf("discovered %v", n)
	}
	for _, e := range obs.Entities {
		if e.Type == "package.helm_chart" && (e.Attrs["latest"] != "1.1.0" || len(e.Attrs["versions"].([]map[string]any)) != 2) {
			t.Fatalf("chart: %+v", e.Attrs)
		}
	}
}

func push(t *testing.T, base, repo, mediaType string, b []byte) string {
	t.Helper()
	d := sha256.Sum256(b)
	digest := "sha256:" + hex.EncodeToString(d[:])
	resp, err := http.Post(base+"/v2/"+repo+"/blobs/uploads/", "", nil)
	if err != nil || resp.StatusCode != 202 {
		t.Fatalf("upload start: %v %v", resp, err)
	}
	loc := resp.Header.Get("Location")
	if !strings.HasPrefix(loc, "http") {
		loc = base + loc
	}
	sep := "?"
	if strings.Contains(loc, "?") {
		sep = "&"
	}
	req, _ := http.NewRequest("PUT", loc+sep+"digest="+digest, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err = http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 201 {
		t.Fatalf("upload: %v %v", resp, err)
	}
	return digest
}

func putManifest(t *testing.T, base, repo, tag string, m map[string]any) {
	b, _ := json.Marshal(m)
	req, _ := http.NewRequest("PUT", base+"/v2/"+repo+"/manifests/"+tag, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 201 {
		t.Fatalf("manifest: %v %v", resp, err)
	}
}

func desc(mt, digest string, size int) map[string]any {
	return map[string]any{"mediaType": mt, "digest": digest, "size": size}
}

// TestLiveOCISource pushes an extension artifact, a Helm chart artifact and an image to a real
// Distribution registry and discovers each as its package kind.
func TestLiveOCISource(t *testing.T) {
	base := providertest.Env(t, "AETHER_TEST_REGISTRY", "scripts/test-targets.sh registry")
	pub, priv, _ := ed25519.GenerateKey(nil)
	run := fmt.Sprint(time.Now().UnixNano() % 1e6)
	b, _ := bundle(t, priv, "acme/notifier", "0.3.0")
	cfg, _ := json.Marshal(OCIConfig{Manifest: b.Manifest, Signature: b.Signature, KeyID: b.KeyID})
	extRepo := "ext" + run + "/notifier"
	cd, md := push(t, base, extRepo, ConfigMediaType, cfg), push(t, base, extRepo, ModuleMediaType, module)
	putManifest(t, base, extRepo, "0.3.0", map[string]any{"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json", "artifactType": ArtifactType,
		"config": desc(ConfigMediaType, cd, len(cfg)), "layers": []any{desc(ModuleMediaType, md, len(module))}})
	chartRepo := "ext" + run + "/charts/web"
	hc := []byte(`{"name":"web","version":"1.4.0","appVersion":"2.0","description":"web app"}`)
	hd, ld := push(t, base, chartRepo, HelmConfigType, hc), push(t, base, chartRepo, "application/vnd.cncf.helm.chart.content.v1.tar+gzip", []byte("not-a-real-tgz"))
	putManifest(t, base, chartRepo, "1.4.0", map[string]any{"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
		"config": desc(HelmConfigType, hd, len(hc)), "layers": []any{desc("application/vnd.cncf.helm.chart.content.v1.tar+gzip", ld, 14)}})
	imgRepo := "ext" + run + "/app"
	ic := []byte(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}`)
	id := push(t, base, imgRepo, "application/vnd.oci.image.config.v1+json", ic)
	putManifest(t, base, imgRepo, "v1", map[string]any{"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
		"config": desc("application/vnd.oci.image.config.v1+json", id, len(ic)), "layers": []any{}})

	p := New()
	conn := provider.Connection{ID: "oci", Config: map[string]any{"kind": "oci", "url": base, "allow_http": true, "repositories": []any{extRepo, chartRepo, imgRepo}}}
	if err := p.Health(context.Background(), conn); err != nil {
		t.Fatal(err)
	}
	obs, n := providertest.Discover(t, p, conn)
	if n["package.extension"] != 1 || n["package.helm_chart"] != 1 || n["package.container_image"] != 1 {
		t.Fatalf("discovered %v warnings %v", n, obs.Warnings)
	}
	checkExtension(t, obs, "acme/notifier", "0.3.0", pub)
	// The registry listing works too.
	conn.Config["repositories"] = nil
	if _, n := providertest.Discover(t, p, conn); n["package.extension"] < 1 {
		t.Fatalf("catalog listing: %v", n)
	}
}

// TestLiveGiteaSource attaches a bundle to a release on a real Gitea 1.22 server.
func TestLiveGiteaSource(t *testing.T) {
	base := providertest.Env(t, "AETHER_TEST_GITEA_A", "scripts/test-targets.sh git")
	token := os.Getenv("AETHER_TEST_GITEA_A_TOKEN")
	pub, priv, _ := ed25519.GenerateKey(nil)
	name := fmt.Sprintf("ext%d", time.Now().UnixNano()%1000000)
	call := func(method, path string, body any, want int) map[string]any {
		raw, _ := json.Marshal(body)
		req, _ := http.NewRequest(method, base+"/api/v1"+path, bytes.NewReader(raw))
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
	call("POST", "/user/repos", map[string]any{"name": name, "auto_init": true, "default_branch": "main", "private": true}, 201)
	rel := call("POST", "/repos/aeth/"+name+"/releases", map[string]any{"tag_name": "v1.0.0", "target_commitish": "main", "name": "first"}, 201)
	_, raw := bundle(t, priv, "acme/reporter", "1.0.0")
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, _ := mw.CreateFormFile("attachment", "reporter"+BundleFileSuffix)
	fw.Write(raw)
	mw.Close()
	req, _ := http.NewRequest("POST", fmt.Sprintf("%s/api/v1/repos/aeth/%s/releases/%v/assets?name=reporter%s", base, name, rel["id"], BundleFileSuffix), &body)
	req.Header.Set("Authorization", "token "+token)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 201 {
		t.Fatalf("asset upload: %v %v", resp, err)
	}
	p := New()
	conn := provider.Connection{ID: "gitea", Secret: token, Config: map[string]any{"kind": "gitea", "url": base, "allow_http": true, "repositories": []any{"aeth/" + name}}}
	if err := p.Health(context.Background(), conn); err != nil {
		t.Fatal(err)
	}
	obs, n := providertest.Discover(t, p, conn)
	if n["package.extension"] != 1 || n["package.release"] != 1 {
		t.Fatalf("discovered %v warnings %v", n, obs.Warnings)
	}
	checkExtension(t, obs, "acme/reporter", "1.0.0", pub)
	// Private repository: without the token the source refuses or hides it.
	conn.Secret = ""
	if _, err := p.Discover(context.Background(), conn); err == nil {
		if obs, _ := providertest.Discover(t, p, conn); len(obs.Warnings) == 0 {
			t.Fatal("private releases readable without a token")
		}
	}
}
