package federation

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func es256(t *testing.T, k *ecdsa.PrivateKey, header, claims map[string]any) string {
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	in := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c)
	d := sha256.Sum256([]byte(in))
	r, s, err := ecdsa.Sign(rand.Reader, k, d[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return in + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestVerifyIDToken(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	keys := map[string]crypto.PublicKey{"e1": &k.PublicKey}
	now := time.Now()
	base := func() map[string]any {
		return map[string]any{"iss": "https://idp", "aud": []string{"app", "other"}, "azp": "app", "sub": "u1", "exp": now.Add(time.Minute).Unix(), "iat": now.Unix(), "nonce": "n1", "email": "a@b.c", "groups": "admins"}
	}
	tok := es256(t, k, map[string]any{"alg": "ES256", "kid": "e1"}, base())
	c, err := VerifyIDToken(tok, keys, "https://idp", "app", "n1", now)
	if err != nil || c.Email != "a@b.c" || c.Groups("groups")[0] != "admins" {
		t.Fatalf("valid token: %+v %v", c, err)
	}
	cases := map[string]func(h, c map[string]any){
		"issuer":     func(h, c map[string]any) { c["iss"] = "https://evil" },
		"audience":   func(h, c map[string]any) { c["aud"] = "someone-else" },
		"authorized": func(h, c map[string]any) { c["azp"] = "other" },
		"expired":    func(h, c map[string]any) { c["exp"] = now.Add(-time.Hour).Unix() },
		"nonce":      func(h, c map[string]any) { c["nonce"] = "n2" },
		"unknown":    func(h, c map[string]any) { h["kid"] = "zz" },
		"algorithm":  func(h, c map[string]any) { h["alg"] = "HS256" },
	}
	for want, mut := range cases {
		h, cl := map[string]any{"alg": "ES256", "kid": "e1"}, base()
		mut(h, cl)
		if _, err := VerifyIDToken(es256(t, k, h, cl), keys, "https://idp", "app", "n1", now); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", want, err)
		}
	}
	// alg=none with an empty signature is refused.
	parts := strings.Split(tok, ".")
	h, _ := json.Marshal(map[string]any{"alg": "none", "kid": "e1"})
	if _, err := VerifyIDToken(base64.RawURLEncoding.EncodeToString(h)+"."+parts[1]+".", keys, "https://idp", "app", "n1", now); err == nil {
		t.Fatal("alg none accepted")
	}
	// A tampered payload fails the signature.
	cl := base()
	cl["email"] = "root@b.c"
	pb, _ := json.Marshal(cl)
	if _, err := VerifyIDToken(parts[0]+"."+base64.RawURLEncoding.EncodeToString(pb)+"."+parts[2], keys, "https://idp", "app", "n1", now); err == nil {
		t.Fatal("tampered token accepted")
	}
}

func TestRoleFor(t *testing.T) {
	m := map[string]string{"devs": "developer", "ops": "operator", "audit": "auditor"}
	if r := RoleFor([]string{"audit", "devs", "ops"}, m, "viewer"); r != "operator" {
		t.Fatalf("most privileged: %s", r)
	}
	if r := RoleFor([]string{"x"}, m, "viewer"); r != "viewer" {
		t.Fatalf("default: %s", r)
	}
	if r := RoleFor(nil, m, ""); r != "" {
		t.Fatalf("no access: %s", r)
	}
}
