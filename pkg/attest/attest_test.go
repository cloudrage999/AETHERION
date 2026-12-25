package attest

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/aetherion/aetherion/pkg/pqc"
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

func TestSignAllPostQuantum(t *testing.T) {
	_, edPriv, _ := ed25519.GenerateKey(nil)
	seed, pqPub, err := pqc.NewMLDSAKey()
	if err != nil {
		t.Fatal(err)
	}
	st, _ := NewStatement("app", "sha256:"+strings.Repeat("a1", 32), PredicateSLSAProvenance, map[string]any{})
	env, err := SignAll(st, func(m []byte) (string, []byte, error) { return "ed", ed25519.Sign(edPriv, m), nil },
		func(m []byte) (string, []byte, error) {
			s, err := pqc.SignMLDSA(seed, m)
			return pqc.MLDSAKeyID(pqPub), s, err
		})
	if err != nil || len(env.Signatures) != 2 {
		t.Fatalf("%v %+v", err, env)
	}
	if _, err := VerifyWithKey(env, edPriv.Public().(ed25519.PublicKey)); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyWithMLDSAKey(env, pqPub); err != nil {
		t.Fatal(err)
	}
	_, valid, err := env.VerifyAll(func(k string, m, s []byte) (bool, error) { return k != "ed" && pqc.VerifyMLDSA(pqPub, m, s), nil })
	if err != nil || len(valid) != 1 || !pqc.IsMLDSAKeyID(valid[0]) {
		t.Fatalf("%v %v", valid, err)
	}
	env.Payload = env.Payload[:len(env.Payload)-4] + "AAAA"
	if _, err := VerifyWithMLDSAKey(env, pqPub); err == nil {
		t.Fatal("tampered payload verified")
	}
}
