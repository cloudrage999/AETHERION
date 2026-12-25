package api_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aetherion/aetherion/pkg/extsdk"
	"github.com/aetherion/aetherion/providers/pkgsource"
)

// TestPackageDiscoverySources discovers extension bundles from a package directory through a
// worker (CAP-EXT-014) and checks the registry's assessment of each: signature against the
// namespace's keys, namespace ownership, already-published content and look-alike names.
func TestPackageDiscoverySources(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(pkgsource.DirsEnv, dir)
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	x := o + "/extensions"
	m := func(v any) map[string]any { return v.(map[string]any) }
	module := []byte("\x00asm\x01\x00\x00\x00")
	e.do("POST", x+"/namespaces", tok, map[string]any{"name": "pkgdisc"}, 201)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	key := e.do("POST", x+"/namespaces/pkgdisc/keys", tok, map[string]any{"public_key": base64.StdEncoding.EncodeToString(pub)}, 201)["id"].(string)
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	write := func(file, name, version string, signer ed25519.PrivateKey, signedManifest string) {
		mf := extManifest(name, version, "")
		if signedManifest == "" {
			signedManifest = mf
		}
		raw, _ := json.Marshal(pkgsource.Bundle{Manifest: mf, Module: base64.StdEncoding.EncodeToString(module), KeyID: key,
			Signature: extsdk.Sign(signer, []byte(signedManifest), module, nil)})
		if err := os.WriteFile(filepath.Join(dir, file+pkgsource.BundleFileSuffix), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("alpha", "pkgdisc/alpha", "1.0.0", priv, "")
	write("beta", "pkgdisc/beta", "1.0.0", stranger, "")                                      // signed by a key the registry does not hold
	write("gamma", "pkgdisc/gamma", "1.0.0", priv, extManifest("pkgdisc/gamma", "9.9.9", "")) // signature over other content
	write("delta", "unknownns/delta", "1.0.0", priv, "")                                      // namespace nobody claimed

	conn := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "pkg-dir", "provider": "pkgsource", "discover": true,
		"config": map[string]any{"kind": "directory", "path": dir}}, 201)["connection"])["id"].(string)
	list := func() map[string]map[string]any {
		out := map[string]map[string]any{}
		for _, it := range e.do("GET", x+"/discovered?kind=extension", tok, nil, 200)["items"].([]any) {
			out[m(it)["name"].(string)] = m(it)
		}
		return out
	}
	var got map[string]map[string]any
	e.drive(func() bool { got = list(); return len(got) == 4 })
	a := func(name string) map[string]any { return m(got[name]["assessment"]) }
	if s := a("pkgdisc/alpha@1.0.0"); s["signature"] != "valid" || s["namespace"] != "mine" || s["published"] != "no" || s["publishable"] != true {
		t.Fatalf("alpha: %v", s)
	}
	if a("pkgdisc/beta@1.0.0")["signature"] != "invalid" || a("pkgdisc/gamma@1.0.0")["signature"] != "invalid" {
		t.Fatalf("beta %v gamma %v", a("pkgdisc/beta@1.0.0"), a("pkgdisc/gamma@1.0.0"))
	}
	if s := a("unknownns/delta@1.0.0"); s["namespace"] != "unclaimed" || s["signature"] != "key_not_in_namespace" || s["publishable"] != false {
		t.Fatalf("delta: %v", s)
	}
	if _, leaked := got["pkgdisc/alpha@1.0.0"]["attrs"].(map[string]any)["signature"]; leaked {
		t.Fatal("signature returned in attrs")
	}
	if got["pkgdisc/alpha@1.0.0"]["connection_id"] != conn || got["pkgdisc/alpha@1.0.0"]["source"] != "directory" {
		t.Fatalf("provenance: %v", got["pkgdisc/alpha@1.0.0"])
	}

	// Publishing alpha through the signed path makes the discovered copy "same_digest"; a
	// look-alike bundle and a changed copy of the same version are flagged.
	mf := extManifest("pkgdisc/alpha", "1.0.0", "")
	e.do("POST", x+"/publish", tok, map[string]any{"manifest": mf, "module": base64.StdEncoding.EncodeToString(module),
		"signature": extsdk.Sign(priv, []byte(mf), module, nil), "key_id": key, "visibility": "private"}, 201)
	write("a1pha", "pkgdisc/a1pha", "1.0.0", priv, "")
	e.do("POST", o+"/connections/"+conn+"/discover", tok, nil, 0)
	e.drive(func() bool { got = list(); return len(got) == 5 })
	if s := a("pkgdisc/alpha@1.0.0"); s["published"] != "same_digest" || s["publishable"] != false {
		t.Fatalf("alpha after publish: %v", s)
	}
	if s := a("pkgdisc/a1pha@1.0.0"); s["signature"] != "valid" || s["publishable"] != false || !strings.Contains(strings.Join(func() []string {
		var o []string
		for _, v := range s["look_alike_of"].([]any) {
			o = append(o, v.(string))
		}
		return o
	}(), ","), "pkgdisc/alpha") {
		t.Fatalf("a1pha: %v", s)
	}
	e.do("GET", x+"/discovered?kind=npm", tok, nil, 400)
	if n := len(e.do("GET", x+"/discovered", tok, nil, 200)["items"].([]any)); n != 5 {
		t.Fatalf("all kinds: %d", n)
	}
}
