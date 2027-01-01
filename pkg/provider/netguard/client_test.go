package netguard

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPublicOnly(t *testing.T) {
	for _, a := range []string{"10.1.2.3", "172.20.0.1", "192.168.1.1", "127.0.0.1", "100.64.0.9", "100.100.100.200", "169.254.169.254", "::1", "fd12::1",
		"::ffff:10.0.0.1", "64:ff9b::a00:1", "2002:a00:1::", "0.0.0.0"} {
		if !IsPrivate(net.ParseIP(a)) {
			t.Errorf("%s counts as public", a)
		}
	}
	for _, a := range []string{"1.1.1.1", "2606:4700::1111"} {
		if IsPrivate(net.ParseIP(a)) {
			t.Errorf("%s counts as private", a)
		}
	}
}

// A redirect to another host would carry tokens in custom headers and the body with it.
func TestCredentialsStayOnTheHost(t *testing.T) {
	leaked := 0
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { leaked++ }))
	defer other.Close()
	mux := http.NewServeMux()
	mux.HandleFunc("/away", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	})
	mux.HandleFunc("/moved", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/here", http.StatusFound) })
	mux.HandleFunc("/here", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := (&Policy{}).Client(5 * time.Second)
	if _, err := c.Post(srv.URL+"/away", "text/plain", strings.NewReader("secret")); err == nil || !strings.Contains(err.Error(), "refusing a redirect") {
		t.Fatalf("redirect to another host: %v", err)
	}
	if leaked != 0 {
		t.Fatal("the request reached the other host")
	}
	resp, err := c.Get(srv.URL + "/moved")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("redirect on the same host: %v", err)
	}
	resp.Body.Close()
	if _, err := PublicOnly().Client(5 * time.Second).Get(srv.URL + "/here"); !IsRefused(err) {
		t.Fatalf("a private address was reached: %v", err)
	}
}

func TestSameHostRedirectSchemes(t *testing.T) {
	for _, c := range []struct {
		from, to string
		ok       bool
	}{
		{"https://a.example/x", "https://a.example/y", true},
		{"http://a.example/x", "https://a.example/x", true},
		{"https://a.example/x", "http://a.example/x", false},
		{"https://a.example/x", "https://a.example:8443/x", false},
		{"https://a.example/x", "https://b.a.example/x", false},
	} {
		from, _ := http.NewRequest("GET", c.from, nil)
		to, _ := http.NewRequest("GET", c.to, nil)
		if err := SameHostRedirect(to, []*http.Request{from}); (err == nil) != c.ok {
			t.Errorf("%s to %s: %v", c.from, c.to, err)
		}
	}
}
