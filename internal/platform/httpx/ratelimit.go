package httpx

import (
	"context"
	"crypto/sha256"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// RateLimiter is a fixed-window limiter. A caller is counted by its credential once the
// server has accepted that credential, and by its address until then, so inventing a new
// token for every request does not buy a new budget.
type RateLimiter struct {
	mu     sync.Mutex
	limit  int
	window time.Duration
	counts map[string]*bucket
	max    int // entries held at most
}

type bucket struct {
	start time.Time
	n     int
	known bool // the credential behind this key has been accepted
}

// NewRateLimiter allows limit requests per window per key.
func NewRateLimiter(limit int, window time.Duration) *RateLimiter {
	return &RateLimiter{limit: limit, window: window, counts: map[string]*bucket{}, max: 100_000}
}

// Allow records a request for key and reports whether it is within the limit.
func (rl *RateLimiter) Allow(key string, now time.Time) (bool, time.Duration) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	b := rl.counts[key]
	if b == nil {
		if len(rl.counts) >= rl.max {
			rl.evict(now)
		}
		b = &bucket{start: now}
		rl.counts[key] = b
	}
	if now.Sub(b.start) >= rl.window {
		b.start, b.n = now, 0
	}
	b.n++
	if b.n > rl.limit {
		return false, rl.window - now.Sub(b.start)
	}
	return true, 0
}

// evict drops finished windows and, when that does not free a tenth, any entries until it
// does. Clearing everything instead would hand every blocked caller a new budget.
func (rl *RateLimiter) evict(now time.Time) {
	for k, b := range rl.counts {
		if now.Sub(b.start) >= rl.window {
			delete(rl.counts, k)
		}
	}
	for k := range rl.counts {
		if len(rl.counts) <= rl.max*9/10 {
			return
		}
		delete(rl.counts, k)
	}
}

func (rl *RateLimiter) known(key string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	b := rl.counts[key]
	return b != nil && b.known
}

func (rl *RateLimiter) accept(key string, now time.Time) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if b := rl.counts[key]; b != nil {
		b.known = true
		return
	}
	if len(rl.counts) >= rl.max {
		rl.evict(now)
	}
	rl.counts[key] = &bucket{start: now, n: 1, known: true}
}

type acceptKey struct{}

// CredentialAccepted tells the rate limiter that the request's Authorization header was
// valid. Authentication calls it; from then on the credential has a budget of its own.
func CredentialAccepted(ctx context.Context) {
	if f, ok := ctx.Value(acceptKey{}).(func()); ok {
		f()
	}
}

// Middleware enforces the limit per accepted credential, or else per remote IP.
func (rl *RateLimiter) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := ClientIP(r)
		if a := r.Header.Get("Authorization"); a != "" {
			h := sha256.Sum256([]byte(a))
			cred := "tok:" + string(h[:])
			if rl.known(cred) {
				key = cred
			}
			r = r.WithContext(context.WithValue(r.Context(), acceptKey{}, func() { rl.accept(cred, time.Now()) }))
		}
		ok, retry := rl.Allow(key, time.Now())
		if !ok {
			w.Header().Set("Retry-After", strconv.Itoa(int(retry.Seconds())+1))
			Fail(w, r, Errorf(429, "rate_limited", "too many requests"))
			return
		}
		next.ServeHTTP(w, r)
	})
}
