package httpx

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

func TestLoadShedder(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{}, 2)
	l := &LoadShedder{Max: 2}
	h := l.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started <- struct{}{}
		<-release
	}))
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/api/v1/x", nil))
		}()
	}
	<-started
	<-started
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/x", nil))
	if rec.Code != 503 || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("third request must be shed: %d", rec.Code)
	}
	reached := false
	l.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached = true })).
		ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/healthz", nil))
	if !reached {
		t.Fatal("health checks are exempt from shedding")
	}
	close(release)
	wg.Wait()
	if l.InFlight() != 0 {
		t.Fatalf("in-flight leak: %d", l.InFlight())
	}
}
