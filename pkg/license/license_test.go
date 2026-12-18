package license

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestSignVerifyEvaluate(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	otherPub, otherKey, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Date(2027, 1, 10, 0, 0, 0, 0, time.UTC)
	l := License{ID: "lic-001", Customer: "Example Corp", Edition: "enterprise", Support: "24x7", IssuedAt: now, NotBefore: now.AddDate(0, 0, -1),
		ExpiresAt: now.AddDate(1, 0, 0), Limits: Limits{Orgs: 2, Users: 10}}
	doc, err := Sign(l, key)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Verify(doc, []ed25519.PublicKey{otherPub, pub})
	if err != nil || got.Customer != "Example Corp" || got.Limits.Users != 10 {
		t.Fatalf("verify: %+v %v", got, err)
	}
	// Refusals: untrusted key, edited content, unknown fields, no trusted keys.
	if _, err := Verify(doc, []ed25519.PublicKey{otherPub}); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "not trusted") {
		t.Fatalf("untrusted: %v", err)
	}
	var d Document
	_ = json.Unmarshal(doc, &d)
	var lm map[string]any
	_ = json.Unmarshal(d.License, &lm)
	lm["limits"].(map[string]any)["users"] = 1000
	d.License, _ = json.Marshal(lm)
	tampered, _ := json.Marshal(d)
	if _, err := Verify(tampered, []ed25519.PublicKey{pub}); err == nil || !strings.Contains(err.Error(), "changed after signing") {
		t.Fatalf("tampered: %v", err)
	}
	if _, err := Verify([]byte(`{"format":"aetherion.license/v1","license":{},"key_id":"x","signature":"","extra":1}`), []ed25519.PublicKey{pub}); err == nil {
		t.Fatal("unknown field accepted")
	}
	if _, err := Verify(doc, nil); err == nil || !strings.Contains(err.Error(), "AETHER_LICENSE_PUBKEYS") {
		t.Fatalf("no keys: %v", err)
	}
	other, _ := Sign(l, otherKey)
	if _, err := Verify(other, []ed25519.PublicKey{pub}); err == nil {
		t.Fatal("other signer accepted")
	}
	if _, err := Sign(License{ID: "x"}, key); err == nil {
		t.Fatal("incomplete license signed")
	}

	// Evaluation: states and limits; nothing here can disable anything.
	cases := []struct {
		at    time.Time
		state string
	}{{now, "valid"}, {l.ExpiresAt.AddDate(0, 0, -10), "expiring"}, {l.ExpiresAt, "expired"}, {l.NotBefore.Add(-time.Hour), "not_yet_valid"}}
	for _, c := range cases {
		if st := Evaluate(got, Usage{}, c.at); st.State != c.state || st.Enforced {
			t.Errorf("%v: %s, want %s", c.at, st.State, c.state)
		}
	}
	st := Evaluate(got, Usage{Orgs: 3, Users: 10, Connections: 500}, now)
	if len(st.Warnings) != 1 || !strings.Contains(st.Warnings[0], "organizations: 3 in use, 2 subscribed") {
		t.Fatalf("limits: %v", st.Warnings)
	}
	if st := Evaluate(nil, Usage{Orgs: 1}, now); st.State != "community" || len(st.Warnings) != 0 {
		t.Fatalf("community: %+v", st)
	}
}
