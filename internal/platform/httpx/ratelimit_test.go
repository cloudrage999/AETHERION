package httpx

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestRateLimiterWindow(t *testing.T) {
	rl := NewRateLimiter(3, time.Minute)
	now := time.Unix(1_700_000_000, 0)
	for i := 0; i < 3; i++ {
		if ok, _ := rl.Allow("a", now); !ok {
			t.Fatalf("request %d should pass", i+1)
		}
	}
	ok, retry := rl.Allow("a", now.Add(10*time.Second))
	if ok || retry != 50*time.Second {
		t.Fatalf("4th request: ok=%v retry=%v, want blocked with 50s retry", ok, retry)
	}
	if ok, _ := rl.Allow("b", now); !ok {
		t.Fatal("keys are independent")
	}
	if ok, _ := rl.Allow("a", now.Add(time.Minute)); !ok {
		t.Fatal("a new window resets the budget")
	}
}

func TestRateLimiterMiddleware(t *testing.T) {
	h := NewRateLimiter(1, time.Minute).Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	do := func(auth string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "/x", nil)
		r.RemoteAddr = "10.0.0.1:1234"
		if auth != "" {
			r.Header.Set("Authorization", auth)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if do("").Code != 204 {
		t.Fatal("first request passes")
	}
	w := do("")
	if w.Code != 429 || w.Header().Get("Retry-After") == "" {
		t.Fatalf("second request from same IP: %d, Retry-After=%q", w.Code, w.Header().Get("Retry-After"))
	}
	if do("Bearer aet_0123456789abcdefghijklmnop").Code != 204 {
		t.Fatal("tokens are limited separately from the anonymous IP budget")
	}
}
