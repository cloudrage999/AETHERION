// Package k6 is the first-party k6 load-testing provider. A connection names one HTTP service
// and the ceilings an operator accepts for it (requests per second, duration). A load test is a
// change: its plan states exactly how many requests will be sent, the worker runs k6 with a
// script AETHERION generates (no user JavaScript), thresholds decide pass or fail, and
// verification checks the service still answers afterwards.
package k6

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
)

// Name is the provider identifier.
const Name = "k6"

// Hard ceilings that no connection can raise.
const (
	HardMaxRPS      = 2000
	HardMaxDuration = time.Hour
)

// Provider implements provider.Provider for k6.
type Provider struct {
	Binary string
}

// New returns a provider using AETHER_K6_BIN (default "k6").
func New() *Provider {
	b := os.Getenv("AETHER_K6_BIN")
	if b == "" {
		b = "k6"
	}
	return &Provider{Binary: b}
}

var pathRe = regexp.MustCompile(`^/[A-Za-z0-9._~!$&'()*+,;=:@%/?-]{0,500}$`)

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	return provider.Capabilities{
		Name: Name, DisplayName: "k6 load testing", Category: "testing", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"k6 0.54"}, Discover: provider.Supported,
		Config: []provider.ParamSpec{{Name: "base_url", Type: "string", Required: true, Description: "The service under test"},
			{Name: "allow_http", Type: "bool", Default: false},
			{Name: "max_rps", Type: "int", Default: 50, Description: "Highest request rate a test may use (hard cap 2000)"},
			{Name: "max_duration_s", Type: "int", Default: 300, Description: "Longest test (hard cap 3600)"}},
		SecretHint: "Optional bearer token sent as Authorization to the service under test.",
		Operations: []provider.OperationSpec{
			{Name: "k6.load_test", Title: "Run a load test", Support: provider.Supported, BaseRisk: "medium", PlanExact: true,
				Description: "Sends a constant arrival rate of GET or HEAD requests to one path for a fixed duration from the worker, with thresholds on p95 latency, error rate and expected status. The plan states the total number of requests. Fails when a threshold is crossed; verification checks the service still answers.",
				Rollback:    "not needed: read-only requests; the test stops at its duration or when cancelled",
				Params: []provider.ParamSpec{{Name: "path", Type: "string", Default: "/"}, {Name: "method", Type: "string", Default: "GET"},
					{Name: "rate", Type: "int", Required: true, Description: "requests per second"}, {Name: "duration_s", Type: "int", Required: true},
					{Name: "expected_status", Type: "int", Default: 200}, {Name: "p95_ms", Type: "int", Default: 500}, {Name: "max_error_rate", Type: "number", Default: 0.01}}},
		},
		Limitations: []string{"GET and HEAD only: load tests never write to the service.", "Load is generated from one worker; distributed or cloud execution is not supported.",
			"Custom k6 scripts are not accepted; summaries from your own k6 runs can be uploaded to code quality instead."},
		CatalogIDs: []string{"CAP-INT-097"},
	}
}

type config struct {
	base        *url.URL
	maxRPS      int
	maxDuration time.Duration
}

func parseConfig(m map[string]any) (config, error) {
	raw := provider.StringParam(m, "base_url")
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil {
		return config{}, provider.Business("base_url must be an http(s) URL without credentials")
	}
	if u.Scheme == "http" && !provider.BoolParam(m, "allow_http", false) {
		return config{}, provider.Business("plain http needs allow_http")
	}
	c := config{base: u, maxRPS: provider.IntParam(m, "max_rps", 50), maxDuration: time.Duration(provider.IntParam(m, "max_duration_s", 300)) * time.Second}
	if c.maxRPS < 1 || c.maxRPS > HardMaxRPS {
		return config{}, provider.Business("max_rps must be between 1 and %d", HardMaxRPS)
	}
	if c.maxDuration < time.Second || c.maxDuration > HardMaxDuration {
		return config{}, provider.Business("max_duration_s must be between 1 and %d", int(HardMaxDuration.Seconds()))
	}
	return c, nil
}

// ValidateConfig checks configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := parseConfig(m)
	return err
}

type test struct {
	url            string
	method         string
	rate           int
	duration       time.Duration
	expectedStatus int
	p95            int
	maxErrorRate   float64
}

func parseTest(c config, params map[string]any) (test, error) {
	t := test{method: strings.ToUpper(provider.StringParam(params, "method")), rate: provider.IntParam(params, "rate", 0),
		duration: time.Duration(provider.IntParam(params, "duration_s", 0)) * time.Second, expectedStatus: provider.IntParam(params, "expected_status", 200),
		p95: provider.IntParam(params, "p95_ms", 500), maxErrorRate: 0.01}
	if v, ok := params["max_error_rate"].(float64); ok {
		t.maxErrorRate = v
	}
	if t.method == "" {
		t.method = "GET"
	}
	if t.method != "GET" && t.method != "HEAD" {
		return t, provider.Business("only GET and HEAD load tests are allowed")
	}
	path := provider.StringParam(params, "path")
	if path == "" {
		path = "/"
	}
	if !pathRe.MatchString(path) || strings.Contains(path, "..") {
		return t, provider.Business("path must be an absolute path on the service")
	}
	ref, _ := url.Parse(path)
	t.url = c.base.ResolveReference(ref).String()
	if t.rate < 1 || t.rate > c.maxRPS {
		return t, provider.Business("rate must be between 1 and the connection's max_rps (%d)", c.maxRPS)
	}
	if t.duration < time.Second || t.duration > c.maxDuration {
		return t, provider.Business("duration_s must be between 1 and the connection's max_duration_s (%d)", int(c.maxDuration.Seconds()))
	}
	if t.expectedStatus < 100 || t.expectedStatus > 599 || t.p95 < 1 || t.maxErrorRate < 0 || t.maxErrorRate > 1 {
		return t, provider.Business("expected_status, p95_ms or max_error_rate out of range")
	}
	return t, nil
}

// script is fixed; the test's values reach it only through the environment.
const script = `import http from 'k6/http';
import { check } from 'k6';
const cfg = JSON.parse(__ENV.AETH_TEST);
export const options = cfg.options;
const params = __ENV.AETH_TOKEN ? { headers: { Authorization: 'Bearer ' + __ENV.AETH_TOKEN } } : {};
export default function () {
  const r = http.request(cfg.method, cfg.url, null, params);
  check(r, { 'expected status': (x) => x.status === cfg.expected_status });
}
`

func (t test) options() map[string]any {
	vus := t.rate
	if vus > 200 {
		vus = 200
	}
	return map[string]any{
		"scenarios": map[string]any{"load": map[string]any{"executor": "constant-arrival-rate", "rate": t.rate, "timeUnit": "1s",
			"duration": fmt.Sprintf("%ds", int(t.duration.Seconds())), "preAllocatedVUs": vus, "maxVUs": vus * 2}},
		"thresholds": map[string]any{
			"http_req_duration": []string{fmt.Sprintf("p(95)<%d", t.p95)},
			"http_req_failed":   []string{fmt.Sprintf("rate<=%g", t.maxErrorRate)},
			"checks":            []string{fmt.Sprintf("rate>=%g", 1-t.maxErrorRate)},
		},
		"summaryTrendStats": []string{"avg", "min", "med", "max", "p(90)", "p(95)", "p(99)"},
		"noConnectionReuse": false, "userAgent": "aetherion-k6",
	}
}

// Summary is what a run reports.
type Summary struct {
	Requests     int64   `json:"requests"`
	RPS          float64 `json:"rps"`
	P95Ms        float64 `json:"p95_ms"`
	P99Ms        float64 `json:"p99_ms"`
	AvgMs        float64 `json:"avg_ms"`
	ErrorRate    float64 `json:"error_rate"`
	ChecksPassed float64 `json:"checks_passed"`
	Passed       bool    `json:"passed"`
	Failed       []string
}

// run executes k6 and parses its summary export.
func (p *Provider) run(ctx context.Context, cn provider.Connection, t test) (*Summary, error) {
	if _, err := exec.LookPath(p.Binary); err != nil {
		return nil, provider.WithCode(provider.Permanent("the k6 binary is not installed on this worker (AETHER_K6_BIN)", err), provider.CodeUnavailable)
	}
	dir, err := os.MkdirTemp("", "aetherion-k6-")
	if err != nil {
		return nil, provider.Transient("cannot create scratch directory", err)
	}
	defer os.RemoveAll(dir)
	if err := os.WriteFile(filepath.Join(dir, "test.js"), []byte(script), 0o600); err != nil {
		return nil, provider.Transient("cannot write script", err)
	}
	cfg, _ := json.Marshal(map[string]any{"options": t.options(), "method": t.method, "url": t.url, "expected_status": t.expectedStatus})
	ctx, cancel := context.WithTimeout(ctx, t.duration+2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, p.Binary, "run", "--quiet", "--no-color", "--no-usage-report", "--summary-export", filepath.Join(dir, "summary.json"), filepath.Join(dir, "test.js"))
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "K6_NO_USAGE_REPORT=true", "AETH_TEST=" + string(cfg)}
	if cn.Secret != "" {
		cmd.Env = append(cmd.Env, "AETH_TOKEN="+cn.Secret)
	}
	var errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &bytes.Buffer{}, &errb
	err = cmd.Run()
	code := 0
	if err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			return nil, provider.Transient("k6 did not run", err)
		}
		code = ee.ExitCode()
	}
	if code != 0 && code != 99 { // 99: thresholds crossed, the summary is still written
		msg := strings.TrimSpace(errb.String())
		if cn.Secret != "" {
			msg = strings.ReplaceAll(msg, cn.Secret, "[REDACTED]")
		}
		if len(msg) > 2000 {
			msg = msg[len(msg)-2000:]
		}
		return nil, provider.Business("k6 exited %d: %s", code, msg)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "summary.json"))
	if err != nil {
		return nil, provider.Transient("k6 wrote no summary", err)
	}
	s, err := ParseSummary(raw)
	if err != nil {
		return nil, err
	}
	if code == 99 && s.Passed {
		s.Passed = false
		s.Failed = append(s.Failed, "k6 reported crossed thresholds")
	}
	return s, nil
}

// ParseSummary reads a k6 --summary-export document.
func ParseSummary(raw []byte) (*Summary, error) {
	var doc struct {
		Metrics map[string]struct {
			Count      float64                    `json:"count"`
			Rate       float64                    `json:"rate"`
			Value      float64                    `json:"value"`
			Avg        float64                    `json:"avg"`
			P95        float64                    `json:"p(95)"`
			P99        float64                    `json:"p(99)"`
			Passes     float64                    `json:"passes"`
			Fails      float64                    `json:"fails"`
			Thresholds map[string]json.RawMessage `json:"thresholds"`
		} `json:"metrics"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || doc.Metrics == nil {
		return nil, provider.Business("not a k6 summary export")
	}
	m := doc.Metrics
	s := &Summary{Requests: int64(m["http_reqs"].Count), RPS: m["http_reqs"].Rate, P95Ms: m["http_req_duration"].P95, P99Ms: m["http_req_duration"].P99,
		AvgMs: m["http_req_duration"].Avg, ErrorRate: m["http_req_failed"].Value, Passed: true}
	if c := m["checks"]; c.Passes+c.Fails > 0 {
		s.ChecksPassed = c.Passes / (c.Passes + c.Fails)
	}
	for name, mt := range m {
		for expr, v := range mt.Thresholds {
			// summary-export reports each threshold as {"ok": bool} (older versions: a bare bool meaning "failed").
			var obj struct {
				OK *bool `json:"ok"`
			}
			var bare bool
			failed := false
			if json.Unmarshal(v, &obj) == nil && obj.OK != nil {
				failed = !*obj.OK
			} else if json.Unmarshal(v, &bare) == nil {
				failed = bare
			}
			if failed {
				s.Passed = false
				s.Failed = append(s.Failed, name+" "+expr)
			}
		}
	}
	if s.Requests == 0 {
		s.Passed = false
		s.Failed = append(s.Failed, "no requests were made")
	}
	return s, nil
}

// Health sends one request to the base URL.
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	c, err := parseConfig(cn.Config)
	if err != nil {
		return err
	}
	_, err = probe(ctx, cn, c.base.String(), "GET")
	return err
}

func probe(ctx context.Context, cn provider.Connection, u, method string) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, u, nil)
	if err != nil {
		return 0, provider.Permanent("bad request", err)
	}
	if cn.Secret != "" {
		req.Header.Set("Authorization", "Bearer "+cn.Secret)
	}
	req.Header.Set("User-Agent", "aetherion-k6")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, provider.WithCode(provider.Transient("service unreachable", err), provider.CodeUnavailable)
	}
	res.Body.Close()
	return res.StatusCode, nil
}

// Discover records the service under test and its ceilings.
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	c, err := parseConfig(cn.Config)
	if err != nil {
		return nil, err
	}
	code, err := probe(ctx, cn, c.base.String(), "GET")
	if err != nil {
		return nil, err
	}
	o := &provider.Observation{ObservedAt: time.Now().UTC()}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "k6.target", Name: c.base.Host, ProviderRef: "k6://" + c.base.Host + c.base.Path,
		Attrs: map[string]any{"base_url": c.base.String(), "max_rps": c.maxRPS, "max_duration_s": int(c.maxDuration.Seconds())}, ObservedState: map[string]any{"status": code}})
	return o, nil
}

// Plan states the load exactly.
func (p *Provider) Plan(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	if r.Operation != "k6.load_test" {
		return nil, provider.Business("unknown operation %q", r.Operation)
	}
	c, err := parseConfig(cn.Config)
	if err != nil {
		return nil, err
	}
	t, err := parseTest(c, r.Params)
	if err != nil {
		return nil, err
	}
	total := t.rate * int(t.duration.Seconds())
	pl := &provider.Plan{Exact: true, TargetRef: "k6://" + c.base.Host + c.base.Path,
		Facts: map[string]any{"url": t.url, "method": t.method, "rate": t.rate, "duration_s": int(t.duration.Seconds()), "total_requests": total,
			"thresholds": map[string]any{"p95_ms": t.p95, "max_error_rate": t.maxErrorRate, "expected_status": t.expectedStatus}},
		Changes: []provider.PlannedChange{{Action: "load", Type: "k6.target", ProviderRef: "k6://" + c.base.Host + c.base.Path,
			Detail: fmt.Sprintf("%d %s requests/s to %s for %s (%d requests)", t.rate, t.method, t.url, t.duration, total)}}}
	if t.rate > c.maxRPS/2 {
		pl.Warnings = append(pl.Warnings, "the rate is above half of the connection's ceiling")
	}
	return pl, nil
}

// Apply runs the test; crossed thresholds fail it with the measured values.
func (p *Provider) Apply(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	if r.Operation != "k6.load_test" {
		return nil, provider.Business("unknown operation %q", r.Operation)
	}
	c, err := parseConfig(cn.Config)
	if err != nil {
		return nil, err
	}
	t, err := parseTest(c, r.Params)
	if err != nil {
		return nil, err
	}
	s, err := p.run(ctx, cn, t)
	if err != nil {
		return nil, err
	}
	line := fmt.Sprintf("%d requests at %.1f/s; p95 %.1f ms, p99 %.1f ms, avg %.1f ms; error rate %.4f; checks %.4f",
		s.Requests, s.RPS, s.P95Ms, s.P99Ms, s.AvgMs, s.ErrorRate, s.ChecksPassed)
	if !s.Passed {
		return nil, provider.Business("load test failed thresholds (%s): %s", strings.Join(s.Failed, "; "), line)
	}
	return &provider.ApplyResult{Applied: true, Output: []string{line, "all thresholds passed"}}, nil
}

// Verify checks the service still answers with the expected status after the test.
func (p *Provider) Verify(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	c, err := parseConfig(cn.Config)
	if err != nil {
		return nil, err
	}
	t, err := parseTest(c, r.Params)
	if err != nil {
		return nil, err
	}
	code, err := probe(ctx, cn, t.url, t.method)
	ok := err == nil && code == t.expectedStatus
	out := provider.Verified
	if !ok {
		out = provider.VerifyFailed
	}
	return &provider.VerifyResult{Outcome: out, Checks: []provider.Check{{Name: "the service answers after the load test", Passed: ok, Detail: fmt.Sprintf("status %d %s", code, errText(err))}}}, nil
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
