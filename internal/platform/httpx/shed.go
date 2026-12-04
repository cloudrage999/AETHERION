package httpx

import (
	"net/http"
	"strings"
	"sync/atomic"

	"github.com/aetherion/aetherion/internal/platform/metrics"
)

// LoadShedder bounds concurrent in-flight requests (CAP-REL-001). Beyond the limit, new
// requests get 503 with Retry-After immediately instead of queueing until every request
// times out. Health, readiness and metrics stay reachable so operators can see the overload.
type LoadShedder struct {
	Max      int64
	inFlight atomic.Int64
}

// InFlight returns the current number of in-flight requests.
func (l *LoadShedder) InFlight() int64 { return l.inFlight.Load() }

// Middleware applies the bound.
func (l *LoadShedder) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if l.Max <= 0 || p == "/healthz" || p == "/readyz" || p == "/metrics" || strings.HasSuffix(p, "/events/stream") {
			next.ServeHTTP(w, r)
			return
		}
		if n := l.inFlight.Add(1); n > l.Max {
			l.inFlight.Add(-1)
			metrics.HTTPShed.Inc()
			w.Header().Set("Retry-After", "1")
			Fail(w, r, Errorf(http.StatusServiceUnavailable, "overloaded", "server is at capacity; retry shortly"))
			return
		}
		defer l.inFlight.Add(-1)
		next.ServeHTTP(w, r)
	})
}
