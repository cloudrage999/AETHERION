package secrets

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestOpenBaoKV2 runs the client against a server that answers like OpenBao's KV v2 API
// (GET /v1/<mount>/data/<path> with X-Vault-Token).
func TestOpenBaoKV2(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != "s.test-token" {
			w.WriteHeader(403)
			_, _ = w.Write([]byte(`{"errors":["permission denied"]}`))
			return
		}
		switch r.URL.Path {
		case "/v1/secret/data/shop/db":
			_, _ = w.Write([]byte(`{"request_id":"1","data":{"data":{"password":"pa55","port":5432},"metadata":{"created_time":"2026-12-01T00:00:00Z","deletion_time":"","destroyed":false,"version":3}}}`))
		case "/v1/secret/data/old":
			_, _ = w.Write([]byte(`{"data":{"data":null,"metadata":{"deletion_time":"2026-12-02T00:00:00Z","destroyed":false,"version":2}}}`))
		default:
			w.WriteHeader(404)
			_, _ = w.Write([]byte(`{"errors":[]}`))
		}
	}))
	defer srv.Close()
	s := &Service{SharedAllowed: func(context.Context, string, string) error { return nil }, Vault: &OpenBao{Addr: srv.URL, Token: "s.test-token"}}
	ctx := context.Background()
	if v, err := s.Resolve(ctx, "t", "vault:secret/shop/db#password"); err != nil || v != "pa55" {
		t.Fatalf("read: %q %v", v, err)
	}
	for ref, want := range map[string]string{
		"vault:secret/shop/db#port":    "not a string",
		"vault:secret/shop/db#missing": "not in",
		"vault:secret/nope#x":          "not found",
		"vault:secret/old#x":           "deleted",
	} {
		if _, err := s.Resolve(ctx, "t", ref); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", ref, err, want)
		}
	}
	for _, bad := range []string{"vault:secret", "vault:secret/x", "vault:/x#y", "vault:secret/../x#y"} {
		if ValidRef(bad) {
			t.Errorf("%s accepted", bad)
		}
	}
	s.Vault.Token = "wrong"
	if _, err := s.Resolve(ctx, "t", "vault:secret/shop/db#password"); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("bad token: %v", err)
	}
	if _, err := (&Service{SharedAllowed: allowAll}).Resolve(ctx, "t", "vault:secret/shop/db#password"); err == nil || !strings.Contains(err.Error(), "AETHER_OPENBAO_ADDR") {
		t.Fatalf("unconfigured: %v", err)
	}
}
