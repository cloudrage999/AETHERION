package api_test

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/aetherion/aetherion/pkg/pqc"
)

// TestPostQuantumTLS serves the real API over TLS the way aetherd does with AETHER_TLS_PQC=required
// (CAP-SEC-031): a default Go client negotiates X25519MLKEM768 and /api/v1/crypto reports it; a
// client offering only classical key exchange is refused. Over plain HTTP the endpoint says so.
func TestPostQuantumTLS(t *testing.T) {
	e := setup(t)
	plain := e.do("GET", "/api/v1/crypto", "", nil, 200)
	if conn := plain["connection"].(map[string]any); conn["tls"] != false || conn["note"] == nil {
		t.Fatalf("plain HTTP: %v", plain)
	}
	e.srv.TLSPQC = pqc.Required
	ts := httptest.NewUnstartedServer(e.srv.Handler())
	ts.TLS = &tls.Config{}
	pqc.Configure(ts.TLS, pqc.Required)
	ts.StartTLS()
	defer ts.Close()

	resp, err := ts.Client().Get(ts.URL + "/api/v1/crypto")
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	json.NewDecoder(resp.Body).Decode(&got)
	resp.Body.Close()
	conn, served := got["connection"].(map[string]any), got["tls"].(map[string]any)
	if conn["post_quantum"] != true || conn["group"] != "X25519MLKEM768" || conn["version"] != "TLS 1.3" {
		t.Fatalf("connection: %v", conn)
	}
	if served["post_quantum_mode"] != "required" || len(served["groups"].([]any)) != 3 {
		t.Fatalf("served: %v", served)
	}
	sigs := got["signatures"].(map[string]any)["attestations"].([]any)
	if len(sigs) != 2 || sigs[1] != "ml-dsa-65" {
		t.Fatalf("signatures: %v", got["signatures"])
	}

	tc := ts.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	tc.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256}
	if resp, err := (&http.Client{Transport: &http.Transport{TLSClientConfig: tc}}).Get(ts.URL + "/api/v1/meta"); err == nil {
		resp.Body.Close()
		t.Fatal("a classical-only client was served in required mode")
	}
}
