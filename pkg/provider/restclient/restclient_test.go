package restclient

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"
)

// PostgreSQL refuses a text cut inside a letter, so a long non-Latin message would fail the write.
func TestSnippetKeepsLettersWhole(t *testing.T) {
	if s := snippet([]byte("x" + strings.Repeat("خطا", 200))); !utf8.ValidString(s) || len(s) < 250 {
		t.Fatalf("%d bytes, valid %v", len(s), utf8.ValidString(s))
	}
}

func TestTokenDoesNotFollowRedirect(t *testing.T) {
	got := ""
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = r.Header.Get("X-Vault-Token") }))
	defer other.Close()
	srv := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusFound))
	defer srv.Close()
	c, err := New(srv.URL, true)
	if err != nil {
		t.Fatal(err)
	}
	c.Header = map[string]string{"X-Vault-Token": "s.secret"}
	if _, err := c.Do(t.Context(), "GET", "/v1/x", nil, nil); err == nil {
		t.Error("the redirect was followed")
	}
	if got != "" {
		t.Error("the token reached another host")
	}
}

// A cut-off body must not pass for a complete answer.
func TestPartialBodyIsAnError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/cut" {
			w.Header().Set("Content-Length", "1000")
		}
		w.Write([]byte(strings.Repeat("x", 100)))
	}))
	defer srv.Close()
	c, _ := New(srv.URL, true)
	if _, b, err := c.Raw(t.Context(), "GET", "/cut", nil, ""); err == nil {
		t.Errorf("broken response accepted with %d bytes", len(b))
	}
	c.MaxResponse = 100
	if _, b, err := c.Raw(t.Context(), "GET", "/", nil, ""); err != nil || len(b) != 100 {
		t.Errorf("response of exactly the limit: %d bytes, %v", len(b), err)
	}
	c.MaxResponse = 99
	if _, _, err := c.Raw(t.Context(), "GET", "/", nil, ""); err == nil {
		t.Error("response over the limit accepted")
	}
}
