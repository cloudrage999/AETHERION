package httpx

import (
	"fmt"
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
	const good = "Bearer aes_0123456789abcdefghijklmnop"
	h := NewRateLimiter(3, time.Minute).Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == good {
			CredentialAccepted(r.Context())
		}
		w.WriteHeader(204)
	}))
	do := func(ip, auth string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "/x", nil)
		r.RemoteAddr = ip + ":1234"
		if auth != "" {
			r.Header.Set("Authorization", auth)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if do("10.0.0.1", good).Code != 204 { // the first use counts for the address
		t.Fatal("first request passes")
	}
	// A new made-up token per request must not buy a new budget.
	for i := range 2 {
		if c := do("10.0.0.1", fmt.Sprintf("Bearer made-up-token-number-%012d", i)).Code; c != 204 {
			t.Fatalf("request %d: %d", i+2, c)
		}
	}
	w := do("10.0.0.1", "Bearer made-up-token-number-000000000099")
	if w.Code != 429 || w.Header().Get("Retry-After") == "" {
		t.Fatalf("rotating tokens avoids the limit: %d, Retry-After=%q", w.Code, w.Header().Get("Retry-After"))
	}
	if do("10.0.0.1", "").Code != 429 {
		t.Fatal("the address is over its limit without a token too")
	}
	// Someone with a valid token behind the same address keeps working, up to the limit.
	for i := range 2 {
		if c := do("10.0.0.1", good).Code; c != 204 {
			t.Fatalf("accepted token, request %d: %d", i, c)
		}
	}
	if do("10.0.0.2", good).Code != 429 {
		t.Fatal("an accepted token has one budget across addresses")
	}
}

// A full table must not reset the callers that are already blocked.
func TestRateLimiterFullTable(t *testing.T) {
	rl := NewRateLimiter(1, time.Minute)
	rl.max = 1000
	now := time.Unix(1_700_000_000, 0)
	for i := range 1000 {
		rl.Allow(fmt.Sprint(i), now)
	}
	rl.Allow("new", now.Add(time.Second))
	blocked := 0
	for i := range 1000 {
		if b := rl.counts[fmt.Sprint(i)]; b != nil {
			blocked++
		}
	}
	if blocked < 850 || len(rl.counts) > rl.max {
		t.Fatalf("%d of 1000 callers still counted, table %d", blocked, len(rl.counts))
	}
	rl.Allow("later", now.Add(2*time.Minute))
	if _, ok := rl.counts["later"]; !ok {
		t.Fatal("entry lost")
	}
}
