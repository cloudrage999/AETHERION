package api_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aetherion/aetherion/internal/brokerage"
)

// TestMarketplaceFeeds subscribes to a provider's signed offering feed (CAP-BRK-012) served
// over HTTP and checks verification and sync: offerings arrive as marketplace offerings of the
// publisher, withdrawn ones are retired, provisioning is stripped, and a tampered, replayed,
// expired or wrongly signed feed changes nothing.
func TestMarketplaceFeeds(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	b := o + "/brokerage/marketplace/feeds"
	m := func(v any) map[string]any { return v.(map[string]any) }
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	var mu sync.Mutex
	var served []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		_, _ = w.Write(served)
	}))
	defer srv.Close()
	sign := func(key ed25519.PrivateKey, seq int64, expires time.Time, offerings []map[string]any) []byte {
		p, _ := json.Marshal(map[string]any{"publisher": "Northwind Cloud", "sequence": seq, "issued_at": time.Now().UTC(), "expires_at": expires, "offerings": offerings})
		env, _ := json.Marshal(map[string]string{"payload": base64.StdEncoding.EncodeToString(p), "signature": base64.StdEncoding.EncodeToString(ed25519.Sign(key, p))})
		return env
	}
	serve := func(b []byte) { mu.Lock(); served = b; mu.Unlock() }
	off := func(name string, price float64, extra map[string]any) map[string]any {
		x := map[string]any{"name": name, "category": "gpu", "provider_name": "Someone Else", "source": "internal", "unit": "hour", "price": price,
			"currency": "EUR", "regions": []string{"eu-west"}}
		for k, v := range extra {
			x[k] = v
		}
		return x
	}
	day := time.Now().Add(24 * time.Hour)

	in := map[string]any{"name": "northwind", "url": srv.URL + "/feed.json", "publisher": "Northwind Cloud", "public_key": base64.StdEncoding.EncodeToString(pub)}
	e.do("POST", b, tok, in, 400) // plain http to a private address is refused by default
	brokerage.AllowPrivateFeeds = true
	defer func() { brokerage.AllowPrivateFeeds = false }()
	e.do("POST", b, tok, map[string]any{"name": "bad", "url": srv.URL, "publisher": "N", "public_key": "abc"}, 400)
	f := e.do("POST", b, tok, in, 201)
	fid := f["id"].(string)
	if !strings.HasPrefix(f["key_fingerprint"].(string), "sha256:") || f["sequence"].(float64) != 0 {
		t.Fatalf("feed: %v", f)
	}
	refresh := func() map[string]any { return e.do("POST", b+"/"+fid+"/refresh", tok, nil, 200) }
	offerings := func() map[string]map[string]any {
		out := map[string]map[string]any{}
		for _, x := range e.do("GET", o+"/brokerage/offerings", tok, nil, 200)["items"].([]any) {
			if strings.HasPrefix(m(x)["name"].(string), "northwind/") {
				out[m(x)["name"].(string)] = m(x)
			}
		}
		return out
	}

	serve(sign(priv, 1, day, []map[string]any{off("h100", 2.5, map[string]any{"provision": map[string]any{"connection_id": "x", "operation": "y"}}), off("l40s", 1.1, nil)}))
	r := refresh()
	if r["saved"].(float64) != 2 || r["retired"].(float64) != 0 || m(r["feed"])["status"] != "active" || !strings.Contains(toJSON(r["stripped"]), "provision") {
		t.Fatalf("first sync: %v", r)
	}
	got := offerings()
	h := got["northwind/h100"]
	if len(got) != 2 || h["provider_name"] != "Northwind Cloud" || h["source"] != "marketplace" || h["price_source"] != "marketplace" || h["provision"] != nil {
		t.Fatalf("offerings: %v", got)
	}
	// A new sequence changes a price and withdraws an offering.
	serve(sign(priv, 2, day, []map[string]any{off("h100", 2.2, nil)}))
	if r := refresh(); r["saved"].(float64) != 1 || r["retired"].(float64) != 1 {
		t.Fatalf("second sync: %v", r)
	}
	if got := offerings(); len(got) != 1 || got["northwind/h100"]["price"].(float64) != 2.2 {
		t.Fatalf("after withdrawal: %v", got)
	}
	// Every bad feed is rejected with its reason, and the catalog stays as it was.
	for want, body := range map[string][]byte{
		"not newer":       sign(priv, 2, day, []map[string]any{off("h100", 0.01, nil)}),
		"does not verify": sign(otherPriv, 3, day, []map[string]any{off("h100", 0.01, nil)}),
		"expired":         sign(priv, 3, time.Now().Add(-time.Hour), []map[string]any{off("h100", 0.01, nil)}),
		"signed envelope": []byte("<html>"),
	} {
		serve(body)
		r := refresh()
		if fd := m(r["feed"]); fd["status"] != "failed" || !strings.Contains(fd["last_error"].(string), want) {
			t.Fatalf("%s: %v", want, r)
		}
		if got := offerings(); len(got) != 1 || got["northwind/h100"]["price"].(float64) != 2.2 {
			t.Fatalf("catalog changed by a rejected feed (%s): %v", want, got)
		}
	}
	// Tampering with the payload after signing.
	env := map[string]string{}
	_ = json.Unmarshal(sign(priv, 3, day, []map[string]any{off("h100", 2.75, nil)}), &env)
	p, _ := base64.StdEncoding.DecodeString(env["payload"])
	env["payload"] = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(p), "2.75", "0.1", 1)))
	tampered, _ := json.Marshal(env)
	serve(tampered)
	if fd := m(refresh()["feed"]); fd["status"] != "failed" {
		t.Fatalf("tampered feed accepted: %v", fd)
	}
	// A good feed recovers it; unsubscribing retires its offerings.
	serve(sign(priv, 3, day, []map[string]any{off("h100", 2.0, nil)}))
	if fd := m(refresh()["feed"]); fd["status"] != "active" || fd["sequence"].(float64) != 3 || fd["offerings"].(float64) != 1 {
		t.Fatalf("recovered: %v", fd)
	}
	e.do("DELETE", b+"/"+fid, tok, nil, 200)
	if got := offerings(); len(got) != 0 {
		t.Fatalf("after unsubscribe: %v", got)
	}
}
