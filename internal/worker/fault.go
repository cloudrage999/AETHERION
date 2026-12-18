package worker

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/netguard"
)

// runFaultExperiment runs one approved experiment: the probe must pass before anything is
// touched (steady state); then the fault is injected and the probe repeats until the duration
// ends or it fails abort_after_failures times in a row (auto-abort). The fault is reverted on
// every path, including errors and cancellation, and the probe must pass again within the
// recovery timeout.
func (w *Worker) runFaultExperiment(ctx context.Context, job *jobs.Job) (any, error) {
	var in jobs.FaultInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return nil, provider.Permanent("bad input", err)
	}
	p, c, err := w.connectionAs(ctx, job, in.Target, "")
	if err != nil {
		return nil, err
	}
	fi, ok := p.(provider.FaultInjector)
	if !ok {
		return nil, provider.WithCode(provider.Permanent("provider "+in.Target.Provider+" cannot inject faults", nil), provider.CodeInvalid)
	}
	timeout := 2 * time.Second
	d := netguard.Dialer(timeout)
	client := &http.Client{Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{DialContext: d.DialContext, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, DisableKeepAlives: true}}
	pr := in.Probe
	pr.Samples = 1
	res := &jobs.FaultResult{Samples: []jobs.FaultSample{}}
	var injectedAt time.Time
	check := func(phase string) (bool, error) {
		o, err := probe(ctx, client, pr)
		if err != nil {
			return false, err
		}
		s := jobs.FaultSample{Phase: phase, Passed: o.Passed}
		if !injectedAt.IsZero() {
			s.AtMS = time.Since(injectedAt).Milliseconds()
		}
		if len(o.Statuses) > 0 {
			s.Status = o.Statuses[0]
		}
		if len(o.Errors) > 0 {
			s.Error = o.Errors[0]
		}
		if len(res.Samples) < 2000 {
			res.Samples = append(res.Samples, s)
		}
		return o.Passed, nil
	}
	interval := time.Duration(in.IntervalMS) * time.Millisecond
	sleep := func() error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(interval):
			return nil
		}
	}

	// Steady state: three passing probes in a row before the fault.
	for range 3 {
		ok, err := check("steady")
		if err != nil {
			return nil, err
		}
		if !ok {
			res.Aborted, res.AbortReason = true, "steady state not met: the probe failed before any fault was injected"
			return res, nil
		}
		if err := sleep(); err != nil {
			return nil, err
		}
	}

	revert, err := fi.InjectFault(ctx, c, in.Fault)
	if err != nil {
		return nil, err
	}
	injectedAt = time.Now()
	res.Injected = true
	doRevert := func() {
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		if err := revert(rctx); err != nil {
			res.RevertError = err.Error()
			return
		}
		res.Reverted = true
	}
	reverted := false
	defer func() {
		if !reverted {
			doRevert()
		}
	}()
	deadline := injectedAt.Add(time.Duration(in.DurationS) * time.Second)
	consecutive := 0
	for time.Now().Before(deadline) {
		if err := sleep(); err != nil {
			return nil, err
		}
		ok, err := check("fault")
		if err != nil {
			return nil, err
		}
		if ok {
			consecutive = 0
			continue
		}
		res.FailedDuringFault++
		consecutive++
		if in.AbortAfter > 0 && consecutive >= in.AbortAfter {
			res.Aborted, res.AbortReason = true, fmt.Sprintf("auto-abort: the probe failed %d times in a row", consecutive)
			break
		}
	}
	res.FaultMS = time.Since(injectedAt).Milliseconds()
	doRevert()
	reverted = true
	if !res.Reverted {
		return res, nil
	}
	revertedAt := time.Now()
	for time.Since(revertedAt) < time.Duration(in.RecoveryTimeoutS)*time.Second {
		ok, err := check("recovery")
		if err != nil {
			return nil, err
		}
		if ok {
			res.Recovered, res.RecoveryMS = true, time.Since(revertedAt).Milliseconds()
			break
		}
		if err := sleep(); err != nil {
			return nil, err
		}
	}
	return res, nil
}
