package k6

import (
	"context"
	"fmt"
	"github.com/aetherion/aetherion/pkg/provider/netguard"
	"io"
	"net/http"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/bench"
)

// BenchWorkloads lists the API benchmark (CAP-NEX-031). It runs in the worker with Go's HTTP
// client, not k6, and always at a fixed rate within the connection's max_rps.
func (p *Provider) BenchWorkloads() []provider.BenchWorkload {
	return []provider.BenchWorkload{{Name: "http_get", Kind: "api", OpenLoopOnly: true,
		Description: "GET or HEAD on one path at a fixed rate (rate_per_s, at most the connection's max_rps); a response with another status than expected_status is an error.",
		Params: []provider.ParamSpec{{Name: "path", Type: "string", Default: "/"}, {Name: "method", Type: "string", Default: "GET", Enum: []string{"GET", "HEAD"}},
			{Name: "expected_status", Type: "int", Default: 200}}}}
}

// Bench runs the API workload.
func (p *Provider) Bench(ctx context.Context, cn provider.Connection, req bench.Request) (*bench.Result, error) {
	if req.Workload != "http_get" {
		return nil, provider.Business("unknown workload %q", req.Workload)
	}
	if err := req.Validate(); err != nil {
		return nil, provider.Business("%v", err)
	}
	c, err := parseConfig(cn.Config)
	if err != nil {
		return nil, err
	}
	if req.RatePerS < 1 {
		return nil, provider.Business("API benchmarks need rate_per_s (at most %d for this connection)", c.maxRPS)
	}
	params := map[string]any{"method": provider.StringParam(req.Params, "method"), "path": provider.StringParam(req.Params, "path"),
		"expected_status": provider.IntParam(req.Params, "expected_status", 200), "rate": req.RatePerS, "duration_s": req.DurationS + req.WarmupS}
	t, err := parseTest(c, params)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{DialContext: netguard.DialContext, MaxIdleConnsPerHost: req.Concurrency, MaxConnsPerHost: req.Concurrency}}
	defer client.CloseIdleConnections()
	server := ""
	op := func(ctx context.Context) error {
		r, err := http.NewRequestWithContext(ctx, t.method, t.url, nil)
		if err != nil {
			return err
		}
		if cn.Secret != "" {
			r.Header.Set("Authorization", "Bearer "+cn.Secret)
		}
		r.Header.Set("User-Agent", "aetherion-bench")
		res, err := client.Do(r)
		if err != nil {
			return err
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 16<<20))
		res.Body.Close()
		if res.StatusCode != t.expectedStatus {
			return fmt.Errorf("status %d, want %d", res.StatusCode, t.expectedStatus)
		}
		return nil
	}
	// One request first: the server header names the version, and a wrong path fails fast.
	if r, err := http.NewRequestWithContext(ctx, t.method, t.url, nil); err == nil {
		if cn.Secret != "" {
			r.Header.Set("Authorization", "Bearer "+cn.Secret)
		}
		res, err := client.Do(r)
		if err != nil {
			return nil, provider.WithCode(provider.Transient("service unreachable", err), provider.CodeUnavailable)
		}
		server = res.Header.Get("Server")
		res.Body.Close()
	}
	return bench.Run(ctx, req, t.method+" "+t.url, server, op)
}
