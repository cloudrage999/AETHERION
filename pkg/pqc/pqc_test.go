package pqc

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestHybridTLS runs real TLS handshakes: a required-mode server negotiates X25519MLKEM768
// with a default Go client and refuses a client that offers only classical groups; a
// preferred-mode server still serves that classical client.
func TestHybridTLS(t *testing.T) {
	var got *tls.ConnectionState
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = r.TLS; io.WriteString(w, "ok") })
	for _, mode := range []Mode{Required, Preferred} {
		srv := httptest.NewUnstartedServer(h)
		srv.TLS = &tls.Config{}
		Configure(srv.TLS, mode)
		srv.StartTLS()
		client := func(groups []tls.CurveID) (*http.Response, error) {
			tc := srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
			tc.CurvePreferences = groups
			return (&http.Client{Transport: &http.Transport{TLSClientConfig: tc}}).Get(srv.URL)
		}
		resp, err := client(nil) // Go's defaults
		if err != nil {
			t.Fatalf("%s: default client: %v", mode, err)
		}
		resp.Body.Close()
		if got.CurveID != tls.X25519MLKEM768 || !IsPostQuantum(got.CurveID) || Describe(got)["post_quantum"] != true {
			t.Fatalf("%s: negotiated %v", mode, got.CurveID)
		}
		resp, err = client([]tls.CurveID{tls.X25519})
		if mode == Required {
			if err == nil {
				resp.Body.Close()
				t.Fatal("required mode served a classical-only client")
			}
		} else {
			if err != nil {
				t.Fatalf("preferred mode refused a classical client: %v", err)
			}
			resp.Body.Close()
			if got.CurveID != tls.X25519 || IsPostQuantum(got.CurveID) {
				t.Fatalf("classical client negotiated %v", got.CurveID)
			}
		}
		// A client in required mode refuses a server that offers no hybrid group.
		srv.Close()
	}
	classical := httptest.NewUnstartedServer(h)
	classical.TLS = &tls.Config{}
	Configure(classical.TLS, Off)
	classical.StartTLS()
	defer classical.Close()
	tc := classical.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	Configure(tc, Required)
	if resp, err := (&http.Client{Transport: &http.Transport{TLSClientConfig: tc}}).Get(classical.URL); err == nil {
		resp.Body.Close()
		t.Fatal("required-mode client accepted a classical server")
	}
	if _, err := ParseMode("maybe"); err == nil {
		t.Fatal("bad mode accepted")
	}
}

func TestMLDSA(t *testing.T) {
	seed, pub, err := NewMLDSAKey()
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("statement")
	sig, err := SignMLDSA(seed, msg)
	if err != nil || len(sig) != MLDSASignatureSize || len(pub) != MLDSAPublicKeySize {
		t.Fatalf("sign: %v %d %d", err, len(sig), len(pub))
	}
	if !VerifyMLDSA(pub, msg, sig) {
		t.Fatal("valid signature rejected")
	}
	sig[10] ^= 1
	if VerifyMLDSA(pub, msg, sig) || VerifyMLDSA(pub[:10], msg, sig) {
		t.Fatal("tampered signature accepted")
	}
	sig[10] ^= 1
	if VerifyMLDSA(pub, []byte("other"), sig) {
		t.Fatal("signature over another message accepted")
	}
	if MLDSAKeyID(pub)[:8] != "mldsa65:" {
		t.Fatal(MLDSAKeyID(pub))
	}
}
