package api_test

// Installation subscription end to end (CAP-ADM-005): only platform administrators see and
// install it; tampered, untrusted and expired documents are refused; usage is compared with the
// subscribed limits and produces warnings, never a refusal of normal work.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aetherion/aetherion/internal/license"
)

func TestLicense(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
	put := func(doc []byte, want int) map[string]any {
		req, _ := http.NewRequest("PUT", e.ts.URL+"/api/v1/platform/license", bytes.NewReader(doc))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != want {
			t.Fatalf("PUT license: %d, want %d: %s", resp.StatusCode, want, b)
		}
		var out map[string]any
		_ = json.Unmarshal(b, &out)
		return out
	}
	now := time.Now().UTC()
	lic := license.License{ID: "lic-acme-1", Customer: "Acme", Edition: "enterprise", Support: "business-hours", IssuedAt: now,
		NotBefore: now.Add(-time.Hour), ExpiresAt: now.AddDate(1, 0, 0), Limits: license.Limits{Orgs: 5, Users: 1, Workers: 10}}
	doc, err := license.Sign(lic, key)
	if err != nil {
		t.Fatal(err)
	}
	// Without trusted keys, nothing can be installed; status is community use.
	if st := e.do("GET", "/api/v1/platform/license", tok, nil, 200); st["state"] != "community" || st["enforced"] != false {
		t.Fatalf("initial: %v", st)
	}
	put(doc, 400)
	e.srv.License.Trusted = []ed25519.PublicKey{pub}

	other, _ := license.Sign(lic, otherKey)
	if out := put(other, 400); !strings.Contains(fmt.Sprint(out), "not trusted") {
		t.Fatalf("refusal: %v", out)
	}
	expired := lic
	expired.ID, expired.NotBefore, expired.ExpiresAt = "lic-old", now.AddDate(-2, 0, 0), now.AddDate(-1, 0, 0)
	old, _ := license.Sign(expired, key)
	put(old, 400)
	put([]byte(strings.Replace(string(doc), "enterprise", "unlimited", 1)), 400)

	st := put(doc, 200)
	if st["state"] != "valid" || st["license"].(map[string]any)["customer"] != "Acme" {
		t.Fatalf("installed: %v", st)
	}
	// A second user goes over the subscribed one: a warning, and adding members keeps working.
	e.do("POST", o+"/members", tok, map[string]any{"email": "uma@example.test", "display_name": "Uma", "role": "operator", "password": "uma-long-password"}, 201)
	st = e.do("GET", "/api/v1/platform/license", tok, nil, 200)
	if w := st["warnings"].([]any); len(w) != 1 || !strings.Contains(w[0].(string), "users: 2 in use, 1 subscribed") {
		t.Fatalf("warnings: %v", st["warnings"])
	}
	if u := st["usage"].(map[string]any); u["orgs"] != float64(1) || u["users"] != float64(2) {
		t.Fatalf("usage: %v", u)
	}
	// Organization members, even administrators, cannot see or change it.
	uma := e.login("uma@example.test", "uma-long-password")
	e.do("GET", "/api/v1/platform/license", uma, nil, 403)
	e.do("DELETE", "/api/v1/platform/license", uma, nil, 403)

	// Rotating the signing key out: the installed document no longer verifies and the status
	// says so, still without enforcement.
	e.srv.License.Trusted = []ed25519.PublicKey{}
	st = e.do("GET", "/api/v1/platform/license", tok, nil, 200)
	if st["state"] != "community" || !strings.Contains(strings.Join(toStrings(st["warnings"]), " "), "no longer verifies") {
		t.Fatalf("rotated out: %v", st)
	}
	e.srv.License.Trusted = []ed25519.PublicKey{pub}
	st = e.do("DELETE", "/api/v1/platform/license", tok, nil, 200)
	if st["state"] != "community" || len(st["history"].([]any)) != 1 || st["history"].([]any)[0].(map[string]any)["removed_by"] == nil {
		t.Fatalf("removed: %v", st)
	}
}

func toStrings(v any) []string {
	var out []string
	for _, x := range v.([]any) {
		out = append(out, x.(string))
	}
	return out
}
