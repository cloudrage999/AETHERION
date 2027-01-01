package worker

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/internal/providers"
	"github.com/aetherion/aetherion/pkg/provider"
)

// slowProvider applies for a while and reports whether its context was cancelled.
type slowProvider struct {
	provider.Provider
	started chan struct{}
	release chan struct{}
}

func (p *slowProvider) Describe() provider.Capabilities {
	return provider.Capabilities{Name: "slow", ContractVersion: provider.ContractVersion}
}
func (p *slowProvider) Plan(ctx context.Context, c provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	_, err := p.Apply(ctx, c, r)
	return nil, err
}
func (p *slowProvider) Apply(ctx context.Context, _ provider.Connection, _ provider.ChangeRequest) (*provider.ApplyResult, error) {
	close(p.started)
	select {
	case <-p.release:
		return &provider.ApplyResult{Applied: true}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func testWorker(t *testing.T, h http.HandlerFunc) (*Worker, *slowProvider) {
	t.Helper()
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)
	p := &slowProvider{started: make(chan struct{}), release: make(chan struct{})}
	reg := providers.Default()
	reg.Register(p)
	return New(Config{ControlPlane: ts.URL, Token: "t", ID: "w", DrainTimeout: 300 * time.Millisecond, ReportTimeout: 5 * time.Second}, reg, slog.New(slog.NewTextHandler(io.Discard, nil))), p
}

func applyJob() *jobs.Job {
	in, _ := json.Marshal(jobs.ChangeInput{ChangeID: "c", Connection: jobs.ConnectionRef{ID: "x", Provider: "slow"}})
	return &jobs.Job{ID: "j1", Kind: jobs.KindChangeApply, Input: in}
}

// The control plane is down when the step finishes: the result is re-sent, and the lease is
// kept alive meanwhile.
func TestReportSurvivesControlPlaneOutage(t *testing.T) {
	var tries, beats atomic.Int32
	w, p := testWorker(t, func(rw http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/heartbeat"):
			beats.Add(1)
		case strings.HasSuffix(r.URL.Path, "/complete"):
			if tries.Add(1) < 3 {
				http.Error(rw, "restarting", 503)
				return
			}
		default:
			t.Errorf("unexpected call %s", r.URL.Path)
		}
		rw.WriteHeader(204)
	})
	close(p.release)
	w.process(context.Background(), applyJob(), 300*time.Millisecond)
	if tries.Load() != 3 {
		t.Fatalf("completion sent %d times, want 3", tries.Load())
	}
	if beats.Load() == 0 {
		t.Fatal("the lease must be renewed while the report is being re-sent")
	}
}

// A refused result is reported as an uncertain (transient) failure, never dropped.
func TestRefusedResultIsReportedAsUncertain(t *testing.T) {
	var got map[string]any
	w, p := testWorker(t, func(rw http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/complete") {
			http.Error(rw, "too large", 413)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		rw.WriteHeader(204)
	})
	close(p.release)
	w.process(context.Background(), applyJob(), time.Minute)
	if got["class"] != provider.ClassTransient {
		t.Fatalf("fail report: %v", got)
	}
}

// Shutdown lets a running step finish inside the drain window, and stops it after that.
func TestShutdownDrainsRunningStep(t *testing.T) {
	for _, tc := range []struct {
		name    string
		release bool
		want    string
	}{{"finishes in time", true, "/complete"}, {"too slow", false, "/fail"}} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var calls []string
			w, p := testWorker(t, func(rw http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				calls = append(calls, r.URL.Path)
				rw.WriteHeader(204)
			})
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() { w.process(ctx, applyJob(), time.Minute); close(done) }()
			<-p.started
			cancel()
			if tc.release {
				time.Sleep(50 * time.Millisecond)
				close(p.release)
			}
			<-done
			mu.Lock()
			defer mu.Unlock()
			if len(calls) != 1 || !strings.HasSuffix(calls[0], tc.want) {
				t.Fatalf("calls = %v, want %s", calls, tc.want)
			}
		})
	}
}

// The control plane cannot be reached for as long as the lease lasts, so another worker may get
// the job: the step stops. An apply step gets the drain time on top, because nobody repeats it.
func TestStepStopsWhenLeaseCannotBeRenewed(t *testing.T) {
	for _, tc := range []struct {
		kind     string
		min, max time.Duration
	}{{jobs.KindChangePlan, 250 * time.Millisecond, 500 * time.Millisecond}, {jobs.KindChangeApply, 550 * time.Millisecond, 1200 * time.Millisecond}} {
		var fail atomic.Value
		var attempt atomic.Value
		w, p := testWorker(t, func(rw http.ResponseWriter, r *http.Request) {
			attempt.Store(r.Header.Get(jobs.AttemptHeader) + "/" + r.Header.Get(jobs.ProtocolHeader))
			if strings.HasSuffix(r.URL.Path, "/heartbeat") {
				http.Error(rw, "down", 503)
				return
			}
			fail.Store(r.URL.Path)
			rw.WriteHeader(204)
		})
		j := applyJob()
		j.Kind, j.Attempt = tc.kind, 3
		start := time.Now()
		w.process(context.Background(), j, 300*time.Millisecond)
		if d := time.Since(start); d < tc.min || d > tc.max {
			t.Fatalf("%s stopped after %v, want between %v and %v", tc.kind, d, tc.min, tc.max)
		}
		select {
		case <-p.started:
		default:
			t.Fatal("the step never started")
		}
		if fail.Load() != "/worker/v1/jobs/j1/fail" || attempt.Load() != "3/2" {
			t.Fatalf("outcome %v, attempt/protocol %v", fail.Load(), attempt.Load())
		}
	}
}
