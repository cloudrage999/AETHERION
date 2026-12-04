package remote

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestGuacPayloadRoundTrip(t *testing.T) {
	key, err := ParseGuacKey("4c0b569e4c96df157eee1b65dd0e4d41")
	if err != nil {
		t.Fatal(err)
	}
	p := GuacPayload{Username: "dev", Expires: 1, Connections: map[string]GuacConnection{"db": {Protocol: "ssh", Parameters: map[string]string{"hostname": "h", "password": "p"}}}}
	data, err := EncryptGuacPayload(key, p)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(data, "password") {
		t.Fatal("payload is not encrypted")
	}
	back, err := DecryptGuacPayload(key, data)
	if err != nil || back.Connections["db"].Parameters["password"] != "p" {
		t.Fatalf("%+v %v", back, err)
	}
	raw, _ := base64.StdEncoding.DecodeString(data)
	raw[len(raw)-20] ^= 1
	if _, err := DecryptGuacPayload(key, base64.StdEncoding.EncodeToString(raw)); err == nil {
		t.Fatal("tampered payload accepted")
	}
	other, _ := ParseGuacKey("00000000000000000000000000000000")
	if _, err := DecryptGuacPayload(other, data); err == nil {
		t.Fatal("wrong key accepted")
	}
	for _, k := range []string{"", "xyz", "0123"} {
		if _, err := ParseGuacKey(k); err == nil {
			t.Errorf("key %q accepted", k)
		}
	}
	if GuacClientID("db") != base64.StdEncoding.EncodeToString([]byte("db\x00c\x00json")) {
		t.Fatal("client id")
	}
}

func TestParseUserKey(t *testing.T) {
	small, _ := rsa.GenerateKey(rand.Reader, 2048)
	sp, _ := ssh.NewPublicKey(&small.PublicKey)
	if _, err := ParseUserKey(string(ssh.MarshalAuthorizedKey(sp))); err == nil || !strings.Contains(err.Error(), "3072") {
		t.Fatalf("2048-bit RSA: %v", err)
	}
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ep, _ := ssh.NewPublicKey(&ec.PublicKey)
	if _, err := ParseUserKey(string(ssh.MarshalAuthorizedKey(ep))); err != nil {
		t.Fatalf("ecdsa: %v", err)
	}
	if _, err := ParseUserKey("ssh-ed25519 AAAA"); err == nil {
		t.Fatal("garbage accepted")
	}
}
