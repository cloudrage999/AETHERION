package api_test

// Extensions end to end (CAP-EXT-001..005, 007, 008, 010..013, 015..017): namespaces with
// look-alike protection, Ed25519 publisher keys, signed immutable versions, a public marketplace
// and private packages, dependency resolution with lockfiles, supply-chain admission, real
// WebAssembly invocations in the worker sandbox (manual, event and signed webhook triggers),
// secret configuration brokered to the sandbox, upgrades, canaries with automatic rollback,
// quarantine after repeated failures, trust scores, yank, and publisher revocation that reaches
// every organization's installs.

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aetherion/aetherion/pkg/extsdk"
)

func buildWASM(t *testing.T, ldflags string) []byte {
	t.Helper()
	out := filepath.Join(t.TempDir(), "ext.wasm")
	cmd := exec.Command("go", "build", "-ldflags", ldflags, "-o", out, "github.com/aetherion/aetherion/examples/extensions/labeler")
	cmd.Env = append(os.Environ(), "GOOS=wasip1", "GOARCH=wasm")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, b)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type publisher struct {
	priv  ed25519.PrivateKey
	keyID string
}

func extManifest(name, version string, extra string) string {
	return fmt.Sprintf("apiVersion: aetherion.io/extension/v1\nname: %s\nversion: %s\nkind: function\ndescription: Labels payloads and events.\nlicense: Apache-2.0\n%s", name, version, extra)
}

const labelerExtra = `events:
  - incident.*
webhook: true
dependencies:
  acmecorp/base: ^1.0.0
limits:
  memory_mb: 64
  timeout_seconds: 5
  output_kb: 64
config:
  prefix:
    type: string
  token:
    type: string
    secret: true
`

var extSBOM = `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"name":"extsdk","version":"1.0.0","purl":"pkg:golang/github.com/aetherion/extsdk@1.0.0","licenses":[{"license":{"id":"MIT"}}]}]}`

func (e *env) publishExt(tok, org string, p publisher, manifest string, module []byte, sbom, visibility string, want int) map[string]any {
	e.t.Helper()
	return e.do("POST", "/api/v1/orgs/"+org+"/extensions/publish", tok, map[string]any{"manifest": manifest, "module": base64.StdEncoding.EncodeToString(module),
		"sbom": sbom, "signature": extsdk.Sign(p.priv, []byte(manifest), module, []byte(sbom)), "key_id": p.keyID, "visibility": visibility}, want)
}

func TestExtensions(t *testing.T) {
	if testing.Short() {
		t.Skip("builds wasm modules")
	}
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	x := o + "/extensions"
	good := buildWASM(t, "")
	broken := buildWASM(t, "-X main.broken=yes")
	m := func(v any) map[string]any { return v.(map[string]any) }

	// ---- namespaces and keys ----
	e.do("POST", x+"/namespaces", tok, map[string]any{"name": "aetherion"}, 403) // reserved
	e.do("POST", x+"/namespaces", tok, map[string]any{"name": "acmecorp"}, 201)
	e.do("POST", x+"/namespaces", tok, map[string]any{"name": "acmecorp"}, 409)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	e.do("POST", x+"/namespaces/acmecorp/keys", tok, map[string]any{"public_key": "bm90LWEta2V5"}, 400)
	key := e.do("POST", x+"/namespaces/acmecorp/keys", tok, map[string]any{"public_key": base64.StdEncoding.EncodeToString(pub)}, 201)
	acme := publisher{priv, key["id"].(string)}

	// A second organization with its own publisher.
	e.do("POST", o+"/members", tok, map[string]any{"email": "bob@example.test", "display_name": "Bob", "role": "viewer", "password": "bob-long-password"}, 201)
	btok := e.login("bob@example.test", "bob-long-password")
	e.do("POST", "/api/v1/orgs", btok, map[string]any{"slug": "bobco", "name": "Bob Co"}, 201)
	bx := "/api/v1/orgs/bobco/extensions"
	e.do("POST", bx+"/namespaces", btok, map[string]any{"name": "acmec0rp"}, 409) // look-alike of acmecorp
	e.do("POST", bx+"/namespaces", btok, map[string]any{"name": "bobco"}, 201)
	bpub, bpriv, _ := ed25519.GenerateKey(rand.Reader)
	bkey := e.do("POST", bx+"/namespaces/bobco/keys", btok, map[string]any{"public_key": base64.StdEncoding.EncodeToString(bpub)}, 201)
	bob := publisher{bpriv, bkey["id"].(string)}
	e.do("POST", bx+"/namespaces/acmecorp/keys", btok, map[string]any{"public_key": base64.StdEncoding.EncodeToString(bpub)}, 403) // not theirs

	// ---- publishing ----
	base := extManifest("acmecorp/base", "1.0.0", "")
	e.publishExt(tok, "acme", acme, base, good, extSBOM, "public", 201)
	v1 := extManifest("acmecorp/labeler", "1.0.0", labelerExtra)
	pv := e.publishExt(tok, "acme", acme, v1, good, extSBOM, "public", 201)
	if pv["module_sha256"] != hex.EncodeToString(func() []byte { s := sha256.Sum256(good); return s[:] }()) || pv["has_sbom"] != true {
		t.Fatalf("published: %v", pv)
	}
	e.publishExt(tok, "acme", acme, v1, good, extSBOM, "public", 409) // immutable
	// A signature over different bytes does not verify.
	e.do("POST", x+"/publish", tok, map[string]any{"manifest": extManifest("acmecorp/labeler", "1.0.1", labelerExtra), "module": base64.StdEncoding.EncodeToString(good),
		"sbom": extSBOM, "signature": extsdk.Sign(priv, []byte(v1), good, []byte(extSBOM)), "key_id": acme.keyID}, 422)
	e.publishExt(tok, "acme", acme, extManifest("acmecorp/labeler", "1.0.2", labelerExtra), []byte("#!/bin/sh\necho no"), extSBOM, "", 400) // not wasm
	e.publishExt(tok, "acme", bob, extManifest("acmecorp/labeler", "1.0.3", labelerExtra), good, extSBOM, "", 403)                          // bob's key, acme's namespace
	e.publishExt(tok, "acme", acme, extManifest("acmecorp/labeler", "1.1.0", labelerExtra), good, extSBOM, "", 201)
	e.publishExt(tok, "acme", acme, extManifest("acmecorp/labeler", "1.2.0", labelerExtra), good, "", "", 201) // no SBOM
	e.publishExt(tok, "acme", acme, extManifest("acmecorp/labeler", "2.0.0", labelerExtra), broken, extSBOM, "", 201)
	e.publishExt(tok, "acme", acme, extManifest("acmecorp/internal-tool", "0.1.0", ""), good, extSBOM, "private", 201)
	// Typosquatting: a package that copies a public package's name in another namespace.
	e.publishExt(btok, "bobco", bob, extManifest("bobco/labeler", "1.0.0", ""), good, extSBOM, "public", 409)
	e.publishExt(btok, "bobco", bob, extManifest("bobco/labe1er", "1.0.0", ""), good, extSBOM, "public", 409)

	// ---- marketplace and private registry ----
	names := func(tk, path string) string {
		var out []string
		for _, it := range e.do("GET", path, tk, nil, 200)["items"].([]any) {
			out = append(out, m(it)["name"].(string))
		}
		return strings.Join(out, ",")
	}
	if got := names(tok, x+"/registry"); got != "acmecorp/base,acmecorp/internal-tool,acmecorp/labeler" {
		t.Fatalf("acme registry: %s", got)
	}
	if got := names(btok, bx+"/registry"); got != "acmecorp/base,acmecorp/labeler" { // private package hidden
		t.Fatalf("bob registry: %s", got)
	}
	e.do("GET", bx+"/registry/acmecorp/internal-tool", btok, nil, 404)
	if got := names(tok, x+"/registry?q=label"); got != "acmecorp/labeler" {
		t.Fatalf("search: %s", got)
	}
	if pkg := e.do("GET", x+"/registry/acmecorp/labeler", tok, nil, 200); len(pkg["versions"].([]any)) != 4 || pkg["latest"] != "2.0.0" {
		t.Fatalf("package: %v", pkg)
	}

	// ---- install: config validation, dependency resolution, admission ----
	tokRef := e.do("POST", o+"/secrets", tok, map[string]any{"name": "ext-token", "value": "tok-0123456789"}, 201)["ref"].(string)
	hookRef := e.do("POST", o+"/secrets", tok, map[string]any{"name": "ext-hook", "value": "hook-secret-value"}, 201)["ref"].(string)
	in := map[string]any{"package": "acmecorp/labeler", "constraint": "~1.0.0", "config": map[string]any{"prefix": "x-", "token": "tok-0123456789"}, "webhook_secret_ref": hookRef}
	e.do("POST", x+"/installs", tok, in, 400) // a secret value instead of a reference
	in["config"] = map[string]any{"prefix": "x-", "token": tokRef, "colour": "red"}
	e.do("POST", x+"/installs", tok, in, 400) // undeclared key
	in["config"] = map[string]any{"prefix": "x-", "token": tokRef}
	delete(in, "webhook_secret_ref")
	e.do("POST", x+"/installs", tok, in, 400) // takes webhooks: needs a secret
	in["webhook_secret_ref"] = hookRef
	inst := e.do("POST", x+"/installs", tok, in, 201)
	id := inst["id"].(string)
	if inst["version"] != "1.0.0" || len(inst["lock"].([]any)) != 2 || m(inst["admission"])["allowed"] != true || inst["artifact_id"] == nil {
		t.Fatalf("install: %v", inst)
	}
	if strings.Contains(fmt.Sprint(inst), "tok-0123456789") || strings.Contains(fmt.Sprint(inst), "hook-secret-value") {
		t.Fatal("secret value in install")
	}
	e.do("POST", x+"/installs", tok, in, 409)
	list := e.do("GET", x+"/installs", tok, nil, 200)["items"].([]any)
	var baseID string
	for _, it := range list {
		if m(it)["package"] == "acmecorp/base" {
			baseID = m(it)["id"].(string)
			if m(it)["dependency_of"] != id {
				t.Fatalf("dependency: %v", it)
			}
		}
	}
	if len(list) != 2 || baseID == "" {
		t.Fatalf("installs: %v", list)
	}

	// ---- manual invocation in the WebAssembly sandbox ----
	invoke := func(tk, path string, payload any) map[string]any {
		inv := e.do("POST", path+"/invoke", tk, map[string]any{"payload": payload}, 202)
		var done map[string]any
		e.drive(func() bool {
			done = e.do("GET", strings.Split(path, "/installs/")[0]+"/invocations/"+inv["id"].(string), tk, nil, 200)
			return done["status"] != "queued"
		})
		return done
	}
	ip := x + "/installs/" + id
	r := invoke(tok, ip, map[string]any{"b": 2, "a": 1})
	out := m(r["output"])
	if r["status"] != "succeeded" || fmt.Sprint(out["labels"]) != "[x-key:a x-key:b]" || out["token_configured"] != true || out["extension"] != "acmecorp/labeler@1.0.0" {
		t.Fatalf("invocation: %v", r)
	}
	if !strings.Contains(fmt.Sprint(r["stderr"]), "labeled 2") || strings.Contains(fmt.Sprint(r), "tok-0123456789") {
		t.Fatalf("stderr/secret: %v", r)
	}
	if r := invoke(tok, ip, []int{1}); r["status"] != "failed" || !strings.Contains(fmt.Sprint(r["error"]), "must be a JSON object") {
		t.Fatalf("failing invocation: %v", r)
	}

	// ---- upgrade, rollback ----
	e.do("POST", ip+"/upgrade", tok, map[string]any{"constraint": "1.2.0"}, 403) // admission: no SBOM
	up := e.do("POST", ip+"/upgrade", tok, map[string]any{"constraint": "~1.1.0"}, 200)
	if up["version"] != "1.1.0" || up["previous_version"] != "1.0.0" {
		t.Fatalf("upgrade: %v", up)
	}
	if rb := e.do("POST", ip+"/rollback", tok, map[string]any{"reason": "check"}, 200); rb["version"] != "1.0.0" {
		t.Fatalf("rollback: %v", rb)
	}
	e.do("POST", ip+"/upgrade", tok, map[string]any{"constraint": "~1.1.0"}, 200)

	// ---- event trigger ----
	e.do("POST", o+"/incidents", tok, map[string]any{"title": "Checkout errors", "severity": "sev2", "impact": "degraded"}, 201)
	var evInv map[string]any
	e.drive(func() bool {
		for _, it := range e.do("GET", ip+"/invocations", tok, nil, 200)["items"].([]any) {
			if m(it)["trigger"] == "event" && m(it)["status"] != "queued" {
				evInv = m(it)
				return true
			}
		}
		return false
	})
	if evInv["status"] != "succeeded" || m(evInv["output"])["event_type"] != "incident.opened" || !strings.Contains(fmt.Sprint(m(evInv["output"])["labels"]), "x-severity:attention") {
		t.Fatalf("event invocation: %v", evInv)
	}

	// ---- signed webhook ----
	body := []byte(`{"ticket":"T-1"}`)
	mac := hmac.New(sha256.New, []byte("hook-secret-value"))
	mac.Write(body)
	sig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	hook := "/api/v1/hooks/extensions/" + id
	e.raw("POST", hook, "", body, map[string]string{"X-Aether-Signature": "sha256=00"}, 401)
	wh := e.raw("POST", hook, "", body, map[string]string{"X-Aether-Signature": sig, "X-Aether-Delivery": "d-1"}, 202)
	e.raw("POST", hook, "", body, map[string]string{"X-Aether-Signature": sig, "X-Aether-Delivery": "d-1"}, 409) // replay
	e.drive(func() bool {
		return e.do("GET", x+"/invocations/"+wh["invocation_id"].(string), tok, nil, 200)["status"] == "succeeded"
	})
	e.raw("POST", "/api/v1/hooks/extensions/"+baseID, "", body, map[string]string{"X-Aether-Signature": sig}, 404) // base takes no webhooks

	// ---- canary with automatic rollback ----
	c := e.do("POST", ip+"/upgrade", tok, map[string]any{"constraint": "^2.0.0", "canary_percent": 99}, 200)
	if c["candidate_version"] != "2.0.0" || c["version"] != "1.1.0" || c["canary_percent"].(float64) != 99 {
		t.Fatalf("canary: %v", c)
	}
	for i := 0; i < 12; i++ {
		invoke(tok, ip, map[string]any{"n": i})
		if e.do("GET", ip, tok, nil, 200)["candidate_version"] == nil {
			break
		}
	}
	if st := e.do("GET", ip, tok, nil, 200); st["candidate_version"] != nil || st["version"] != "1.1.0" || st["status"] != "active" {
		t.Fatalf("canary not rolled back: %v", st)
	}
	if lastAuditSeqAction(e, tok, "extension.rolled_back") == 0 {
		t.Fatal("no rollback audit")
	}
	// Promote path: a healthy canary.
	e.do("POST", ip+"/promote", tok, nil, 409) // nothing to promote

	// ---- quarantine after repeated failures ----
	e.do("POST", ip+"/upgrade", tok, map[string]any{"constraint": "^2.0.0"}, 200)
	for i := 0; i < 5; i++ {
		if r := invoke(tok, ip, map[string]any{}); r["status"] != "failed" {
			t.Fatalf("broken version succeeded: %v", r)
		}
	}
	if st := e.do("GET", ip, tok, nil, 200); st["status"] != "quarantined" {
		t.Fatalf("not quarantined: %v", st)
	}
	if r := e.do("POST", ip+"/invoke", tok, map[string]any{"payload": map[string]any{}}, 202); r["status"] != "refused" {
		t.Fatalf("quarantined install ran: %v", r)
	}
	if rb := e.do("POST", ip+"/rollback", tok, map[string]any{"reason": "broken release"}, 200); rb["version"] != "1.1.0" || rb["status"] != "active" {
		t.Fatalf("rollback from quarantine: %v", rb)
	}

	// ---- disable / enable, config ----
	e.do("POST", ip+"/disable", tok, map[string]any{"reason": "maintenance"}, 200)
	if r := e.do("POST", ip+"/invoke", tok, map[string]any{"payload": map[string]any{}}, 202); r["status"] != "refused" {
		t.Fatalf("disabled install ran: %v", r)
	}
	e.do("POST", ip+"/enable", tok, map[string]any{}, 200)
	e.do("PUT", ip+"/config", tok, map[string]any{"config": map[string]any{"prefix": "y-", "token": tokRef}}, 200)
	if r := invoke(tok, ip, map[string]any{"k": 1}); fmt.Sprint(m(r["output"])["labels"]) != "[y-key:k]" {
		t.Fatalf("reconfigured: %v", r)
	}

	// ---- trust ----
	tr := e.do("GET", x+"/registry/acmecorp/labeler/versions/1.1.0/trust", tok, nil, 200)
	before := tr["score"].(float64)
	if before <= 0 || len(tr["signals"].([]any)) != 6 {
		t.Fatalf("trust: %v", tr)
	}
	e.do("POST", bx+"/namespaces/acmecorp/verify", btok, map[string]any{"verified": true}, 403) // not a platform admin
	e.do("POST", x+"/namespaces/acmecorp/verify", tok, map[string]any{"verified": true}, 200)
	if after := e.do("GET", x+"/registry/acmecorp/labeler/versions/1.1.0/trust", tok, nil, 200)["score"].(float64); after != before+20 {
		t.Fatalf("verified publisher: %v -> %v", before, after)
	}

	// ---- another organization installs, then the publisher revokes ----
	bref := e.do("POST", "/api/v1/orgs/bobco/secrets", btok, map[string]any{"name": "hook", "value": "bob-hook"}, 201)["ref"].(string)
	binst := e.do("POST", bx+"/installs", btok, map[string]any{"package": "acmecorp/labeler", "constraint": "~1.1.0", "webhook_secret_ref": bref}, 201)
	bip := bx + "/installs/" + binst["id"].(string)
	if r := invoke(btok, bip, map[string]any{"z": 1}); r["status"] != "succeeded" {
		t.Fatalf("bob invocation: %v", r)
	}
	e.do("GET", bx+"/installs/"+id, btok, nil, 404) // tenant isolation
	e.do("GET", x+"/invocations/"+e.do("GET", bip+"/invocations", btok, nil, 200)["items"].([]any)[0].(map[string]any)["id"].(string), tok, nil, 404)
	e.do("POST", bx+"/registry/acmecorp/labeler/versions/1.1.0/revoke", btok, map[string]any{"reason": "not mine"}, 403)
	rv := e.do("POST", x+"/registry/acmecorp/labeler/versions/1.1.0/revoke", tok, map[string]any{"reason": "compromised build"}, 200)
	if rv["versions_revoked"].(float64) != 1 || rv["installs_revoked"].(float64) != 2 {
		t.Fatalf("revoke: %v", rv)
	}
	if st := e.do("GET", bip, btok, nil, 200); st["status"] != "revoked" {
		t.Fatalf("bob install: %v", st)
	}
	if r := e.do("POST", bip+"/invoke", btok, map[string]any{"payload": map[string]any{}}, 202); r["status"] != "refused" {
		t.Fatalf("revoked install ran: %v", r)
	}
	e.do("POST", bip+"/enable", btok, map[string]any{}, 409)
	// Revoked versions are no longer resolvable.
	e.do("POST", bip+"/upgrade", btok, map[string]any{"constraint": "1.1.0"}, 409)

	// ---- yank ----
	e.do("POST", x+"/registry/acmecorp/labeler/versions/1.0.0/yank", tok, map[string]any{"reason": "superseded"}, 200)
	e.do("POST", bx+"/installs/"+binst["id"].(string)+"/upgrade", btok, map[string]any{"constraint": "1.0.0"}, 409)

	// ---- uninstall ----
	e.do("DELETE", x+"/installs/"+baseID, tok, nil, 409) // needed by acmecorp/labeler
	e.do("DELETE", ip, tok, nil, 200)
	if list := e.do("GET", x+"/installs", tok, nil, 200)["items"].([]any); len(list) != 0 {
		t.Fatalf("after uninstall: %v", list)
	}

	// Audit carries the lifecycle.
	for _, a := range []string{"extension.published", "extension.installed", "extension.upgraded", "extension.quarantined", "extension.revoked", "extension.install.revoked", "extension.uninstalled"} {
		if lastAuditSeqAction(e, tok, a) == 0 {
			t.Fatalf("missing audit %s", a)
		}
	}
}
