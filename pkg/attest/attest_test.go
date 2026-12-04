package attest

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"
)

func TestPAE(t *testing.T) {
	// Vector from the DSSE specification.
	got := string(PAE("http://example.com/HelloWorld", []byte("hello world")))
	want := "DSSEv1 29 http://example.com/HelloWorld 11 hello world"
	if got != want {
		t.Fatalf("PAE = %q", got)
	}
}

func TestSignVerify(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	digest := "sha256:" + strings.Repeat("ab", 32)
	st, err := NewStatement("registry.example/app", digest, PredicateSLSAProvenance, map[string]any{"buildDefinition": map[string]any{"buildType": "https://example/build"}})
	if err != nil {
		t.Fatal(err)
	}
	env, err := Sign(st, func(m []byte) (string, []byte, error) { return "k1", ed25519.Sign(priv, m), nil })
	if err != nil {
		t.Fatal(err)
	}
	got, err := VerifyWithKey(env, pub)
	if err != nil || !got.Covers(digest) || got.Covers("sha256:"+strings.Repeat("cd", 32)) {
		t.Fatalf("verify: %v %v", got, err)
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := VerifyWithKey(env, other); err == nil {
		t.Fatal("wrong key must fail")
	}
	body, _ := base64.StdEncoding.DecodeString(env.Payload)
	env.Payload = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(body), "app", "evil", 1)))
	if _, err := VerifyWithKey(env, pub); err == nil {
		t.Fatal("tampered payload must fail")
	}
	if _, _, err := SplitDigest("md5:abc"); err == nil {
		t.Fatal("bad digest accepted")
	}
}
