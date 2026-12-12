package worker

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/netguard"
)

// runProbe verifies a deployment from outside the cluster it runs in (CAP-DEL-012): each
// probe makes its requests from the worker, through the egress policy, and the outcome goes
// back to the control plane, which decides whether the deployment step passes.
func (w *Worker) runProbe(ctx context.Context, job *jobs.Job) (any, error) {
	var in jobs.ProbeInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return nil, provider.Permanent("bad input", err)
	}
	return RunProbes(ctx, in, nil)
}

// RunProbes runs the probes. rt overrides the transport (tests); nil dials through netguard.
// A probe that cannot connect fails; an egress refusal fails the whole job permanently,
// because it is a configuration problem and says nothing about the deployment.
func RunProbes(ctx context.Context, in jobs.ProbeInput, rt http.RoundTripper) (*jobs.ProbeResult, error) {
	timeout := time.Duration(in.TimeoutMS) * time.Millisecond
	if timeout <= 0 || timeout > time.Minute {
		timeout = 10 * time.Second
	}
	if rt == nil {
		d := netguard.Dialer(timeout)
		rt = &http.Transport{DialContext: d.DialContext, TLSHandshakeTimeout: timeout, ForceAttemptHTTP2: true,
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, DisableKeepAlives: true}
	}
	client := &http.Client{Transport: rt, Timeout: timeout,
		// Redirects are not followed: a 3xx is reported as it is, and a probe expecting one says so.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res := &jobs.ProbeResult{Passed: true}
	for _, p := range in.Probes {
		o, err := probe(ctx, client, p)
		if err != nil {
			return nil, err
		}
		res.Passed = res.Passed && o.Passed
		res.Probes = append(res.Probes, o)
	}
	return res, nil
}

func probe(ctx context.Context, client *http.Client, p jobs.Probe) (jobs.ProbeOutcome, error) {
	o := jobs.ProbeOutcome{Name: p.Name, URL: p.URL, Statuses: []int{}}
	n := p.Samples
	if n <= 0 {
		n = 3
	}
	method := p.Method
	if method == "" {
		method = http.MethodGet
	}
	u, err := url.Parse(p.URL)
	if err != nil {
		return o, provider.Permanent("bad probe url", err)
	}
	var lat []float64
	fail := func(f string, a ...any) {
		o.Failures++
		if len(o.Errors) < 10 {
			o.Errors = append(o.Errors, fmt.Sprintf(f, a...))
		}
	}
	for i := range n {
		if i > 0 {
			select {
			case <-ctx.Done():
				return o, ctx.Err()
			case <-time.After(200 * time.Millisecond):
			}
		}
		o.Samples++
		req, _ := http.NewRequestWithContext(ctx, method, u.String(), nil)
		req.Header.Set("User-Agent", "aetherion-deployment-probe/1")
		start := time.Now()
		resp, err := client.Do(req)
		if err != nil {
			if netguard.IsRefused(err) {
				return o, provider.Permanent("egress refused for probe "+p.Name, err)
			}
			fail("request: %v", errors.Unwrap(err))
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		ms := float64(time.Since(start).Microseconds()) / 1000
		lat = append(lat, ms)
		o.Statuses = append(o.Statuses, resp.StatusCode)
		if resp.TLS != nil {
			o.TLSVersion = tls.VersionName(resp.TLS.Version)
			if len(resp.TLS.PeerCertificates) > 0 {
				days := int(time.Until(resp.TLS.PeerCertificates[0].NotAfter).Hours() / 24)
				o.TLSDaysLeft = &days
			}
		}
		switch {
		case !statusOK(p.ExpectStatus, resp.StatusCode):
			fail("status %d", resp.StatusCode)
		case p.BodyContains != "" && !strings.Contains(string(body), p.BodyContains):
			fail("body does not contain %q", p.BodyContains)
		case p.MaxLatencyMS > 0 && ms > float64(p.MaxLatencyMS):
			fail("latency %.0f ms over %d ms", ms, p.MaxLatencyMS)
		case p.MinTLSDays > 0 && (o.TLSDaysLeft == nil || *o.TLSDaysLeft < p.MinTLSDays):
			fail("certificate must be valid for %d more days", p.MinTLSDays)
		}
	}
	if len(lat) > 0 {
		s := slices.Clone(lat)
		slices.Sort(s)
		o.P50MS, o.MaxMS = s[len(s)/2], s[len(s)-1]
	}
	o.Passed = o.Failures == 0
	return o, nil
}

func statusOK(want []int, got int) bool {
	if len(want) == 0 {
		return got >= 200 && got < 300
	}
	return slices.Contains(want, got)
}
