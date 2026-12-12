package worker

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/aetherion/aetherion/internal/jobs"
)

// TestProbes checks the probe runner against a real TLS server: certificate lifetime,
// expected status (redirects are reported, not followed), body and latency checks.
func TestProbes(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/old":
			http.Redirect(w, r, "/new", http.StatusMovedPermanently)
		case "/slow":
			time.Sleep(60 * time.Millisecond)
			w.Write([]byte("ok"))
		default:
			w.Write([]byte("ok"))
		}
	}))
	defer srv.Close()
	rt := srv.Client().Transport
	run := func(p jobs.Probe) jobs.ProbeOutcome {
		p.Samples = 2
		res, err := RunProbes(context.Background(), jobs.ProbeInput{Probes: []jobs.Probe{p}}, rt)
		if err != nil {
			t.Fatal(err)
		}
		return res.Probes[0]
	}
	if o := run(jobs.Probe{Name: "tls", URL: srv.URL, BodyContains: "ok", MinTLSDays: 30}); !o.Passed || o.TLSVersion == "" || o.TLSDaysLeft == nil || *o.TLSDaysLeft < 30 {
		t.Fatalf("tls probe: %+v", o)
	}
	if o := run(jobs.Probe{Name: "cert", URL: srv.URL, MinTLSDays: 365 * 200}); o.Passed {
		t.Fatalf("a certificate shorter than required passed: %+v", o)
	}
	if o := run(jobs.Probe{Name: "redir", URL: srv.URL + "/old"}); o.Passed || o.Statuses[0] != 301 {
		t.Fatalf("redirect must be reported as 301: %+v", o)
	}
	if o := run(jobs.Probe{Name: "redir-ok", URL: srv.URL + "/old", ExpectStatus: []int{301}}); !o.Passed {
		t.Fatalf("expected 301: %+v", o)
	}
	if o := run(jobs.Probe{Name: "slow", URL: srv.URL + "/slow", MaxLatencyMS: 20}); o.Passed || o.MaxMS < 60 {
		t.Fatalf("latency limit: %+v", o)
	}
	if o := run(jobs.Probe{Name: "body", URL: srv.URL, BodyContains: "nope"}); o.Passed {
		t.Fatalf("body check: %+v", o)
	}
	if o := run(jobs.Probe{Name: "down", URL: "http://127.0.0.1:1/"}); o.Passed || o.Failures != 2 || len(o.Errors) == 0 {
		t.Fatalf("unreachable: %+v", o)
	}
}
