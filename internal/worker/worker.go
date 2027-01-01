// Package worker is the execution plane runtime (aeth-worker). It has no database access:
// it claims jobs over the worker API, obtains per-job credentials from the broker, runs
// provider operations and reports classified results.
package worker

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/aetherion/aetherion/pkg/pqc"
	"github.com/aetherion/aetherion/pkg/provider/netguard"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/internal/providers"
	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/bench"
	"github.com/aetherion/aetherion/pkg/tracing"
)

// Config configures a worker.
type Config struct {
	ControlPlane string
	Token        string
	ID           string
	Pools        []string
	Concurrency  int
	PollInterval time.Duration
	JobTimeout   time.Duration
	// DrainTimeout is how long a running job may continue after shutdown was requested (default
	// 20 s, inside Kubernetes' 30 s grace period).
	DrainTimeout time.Duration
	// ReportTimeout is how long an outcome is re-sent while the control plane is down (default 5 m).
	ReportTimeout time.Duration
	Tracer        *tracing.Tracer // optional; spans per job when set
	Identity      *Identity       // optional workload identity (mTLS); Token may then be empty
	ServerCAs     *x509.CertPool  // optional roots for the control plane's TLS certificate (token auth)
	TLSPQC        pqc.Mode        // post-quantum key exchange to the control plane; empty is Go's default (hybrid preferred)
}

// Worker runs jobs.
type Worker struct {
	progress sync.Map // job id -> latest progress, sent with heartbeats
	Cfg      Config
	Registry *providers.Registry
	Log      *slog.Logger
	HTTP     *http.Client
	Breaker  *Breaker
}

// New creates a worker with defaults.
func New(cfg Config, reg *providers.Registry, log *slog.Logger) *Worker {
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 4
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = time.Second
	}
	if cfg.JobTimeout <= 0 {
		cfg.JobTimeout = 10 * time.Minute
	}
	if cfg.DrainTimeout <= 0 {
		cfg.DrainTimeout = 20 * time.Second
	}
	if cfg.ReportTimeout <= 0 {
		cfg.ReportTimeout = 5 * time.Minute
	}
	hc := &http.Client{Timeout: 60 * time.Second}
	if cfg.Identity != nil {
		hc.Transport = cfg.Identity.Transport()
	} else if cfg.ServerCAs != nil {
		hc.Transport = &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: cfg.ServerCAs}}
	}
	if cfg.TLSPQC != "" {
		tr, _ := hc.Transport.(*http.Transport)
		if tr == nil {
			tr = http.DefaultTransport.(*http.Transport).Clone()
			hc.Transport = tr
		}
		if tr.TLSClientConfig == nil {
			tr.TLSClientConfig = &tls.Config{}
		}
		pqc.Configure(tr.TLSClientConfig, cfg.TLSPQC)
	}
	return &Worker{Cfg: cfg, Registry: reg, Log: log, HTTP: hc, Breaker: NewBreaker(3, 30*time.Second)}
}

var errNoJob = errors.New("no job")

type apiError struct {
	Status int
	Body   string
}

func (e *apiError) Error() string {
	return fmt.Sprintf("control plane returned %d: %s", e.Status, e.Body)
}

type attemptKey struct{}

// forAttempt marks calls about a job with the attempt they speak for, so that the control plane
// can tell an attempt whose lease ran out from the one that replaced it, even in this process.
func forAttempt(ctx context.Context, job *jobs.Job) context.Context {
	return context.WithValue(ctx, attemptKey{}, job.Attempt)
}

// identify says who is calling, and for which attempt when the call is about a job.
func (w *Worker) identify(req *http.Request) {
	if w.Cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+w.Cfg.Token)
	}
	req.Header.Set("X-Aether-Worker-ID", w.Cfg.ID)
	req.Header.Set(jobs.ProtocolHeader, strconv.Itoa(jobs.WorkerProtocol))
	if n, ok := req.Context().Value(attemptKey{}).(int); ok && n > 0 {
		req.Header.Set(jobs.AttemptHeader, strconv.Itoa(n))
	}
}

func (w *Worker) call(ctx context.Context, path string, body any, out any) error {
	b, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(w.Cfg.ControlPlane, "/")+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	w.identify(req)
	req.Header.Set("Content-Type", "application/json")
	resp, err := w.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == 204 {
		if out != nil {
			return errNoJob
		}
		return nil
	}
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		return &apiError{resp.StatusCode, string(data)}
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}

// Run processes jobs until ctx is cancelled.
func (w *Worker) Run(ctx context.Context) {
	var wg sync.WaitGroup
	if w.Cfg.Identity != nil {
		go w.RunIdentity(ctx)
	}
	for i := 0; i < w.Cfg.Concurrency; i++ {
		wg.Add(1)
		go func(slot int) {
			defer wg.Done()
			w.loop(ctx, slot)
		}(i)
	}
	wg.Wait()
}

func (w *Worker) loop(ctx context.Context, slot int) {
	backoff := w.Cfg.PollInterval
	for ctx.Err() == nil {
		processed, err := w.Once(ctx)
		if err != nil && ctx.Err() == nil {
			w.Log.Warn("worker cycle failed", "slot", slot, "err", err)
			backoff = min(backoff*2, 30*time.Second)
		} else {
			backoff = w.Cfg.PollInterval
		}
		if processed {
			continue
		}
		jitter := time.Duration(rand.Int64N(int64(backoff)/2 + 1))
		select {
		case <-ctx.Done():
		case <-time.After(backoff + jitter):
		}
	}
}

// Once claims and processes at most one job. It reports whether a job was processed.
func (w *Worker) Once(ctx context.Context) (bool, error) {
	var claim struct {
		Job          jobs.Job `json:"job"`
		LeaseSeconds int      `json:"lease_seconds"`
	}
	if err := w.call(ctx, "/worker/v1/claim", map[string]any{"pools": w.Cfg.Pools}, &claim); err != nil {
		if errors.Is(err, errNoJob) {
			return false, nil
		}
		return false, err
	}
	w.process(ctx, &claim.Job, time.Duration(claim.LeaseSeconds)*time.Second)
	return true, nil
}

// process runs one leased job and reports its outcome. Cancelling parent (shutdown) lets the
// running step finish for DrainTimeout: stopping a change halfway is worse than stopping late.
// The lease is renewed until the control plane has accepted the report. When it cannot be renewed
// for as long as it lasts, the control plane gives the job up, so the step is stopped here too.
func (w *Worker) process(parent context.Context, job *jobs.Job, lease time.Duration) {
	log := w.Log.With("job_id", job.ID, "kind", job.Kind, "attempt", job.Attempt, "tenant_id", job.TenantID)
	ctx, cancel := context.WithTimeout(forAttempt(context.WithoutCancel(parent), job), w.Cfg.JobTimeout)
	defer cancel()
	stopDrain := context.AfterFunc(parent, func() {
		t := time.NewTimer(w.Cfg.DrainTimeout)
		defer t.Stop()
		select {
		case <-ctx.Done():
		case <-t.C:
			log.Warn("shutdown: stopping a job that did not finish in time")
			cancel()
		}
	})
	defer stopDrain()
	if lease <= 0 {
		lease = time.Minute
	}
	lost := make(chan struct{})
	hbCtx, hbStop := context.WithCancel(forAttempt(context.Background(), job))
	holds := lease
	if job.Kind == jobs.KindChangeApply {
		// Nobody repeats an apply step; the verifier looks at the target a little later. Stopping a
		// change halfway is worse than stopping late, so it gets the time a shutdown would give it.
		holds += w.Cfg.DrainTimeout
	}
	expired := time.NewTimer(holds)
	hbDone := make(chan struct{})
	defer func() { hbStop(); <-hbDone }()
	go func() { // heartbeat
		defer close(hbDone)
		t := time.NewTicker(lease / 3)
		defer t.Stop()
		defer expired.Stop()
		for {
			select {
			case <-hbCtx.Done():
				return
			case <-expired.C:
				log.Warn("the lease could not be renewed; stopping the step")
				cancel() // the report is still sent: the control plane may not have given the job up yet
			case <-t.C:
				hb := map[string]any{}
				if p, ok := w.progress.Load(job.ID); ok {
					hb["progress"] = p
				}
				sent := time.Now()
				one, done := context.WithTimeout(hbCtx, lease/4) // a dead network must not hide that time passes
				err := w.call(one, "/worker/v1/jobs/"+job.ID+"/heartbeat", hb, nil)
				done()
				if err == nil {
					expired.Reset(time.Until(sent.Add(holds)))
				} else if hbCtx.Err() == nil {
					var ae *apiError
					if errors.As(err, &ae) && ae.Status == 409 {
						log.Warn("lease lost; abandoning job")
						close(lost)
						cancel()
						return
					}
				}
			}
		}
	}()
	start := time.Now()
	key := connectionKey(job)
	var result any
	var err error
	if ok, wait := w.Breaker.Allow(key); !ok {
		err = provider.RateLimited(fmt.Sprintf("circuit open for connection %s after repeated failures; retrying in %s", key, wait.Round(time.Second)), wait, nil)
		err = provider.WithCode(err, provider.CodeUnavailable)
		if job.Kind == jobs.KindChangeApply {
			err = &notExecuted{err}
		}
	} else {
		result, err = w.execute(ctx, job)
		w.Breaker.Record(key, err)
		if err != nil && ctx.Err() != nil {
			// Stopped by the job timeout or by shutdown, whatever the provider made of it.
			var ne *notExecuted
			if !errors.As(err, &ne) {
				err = provider.WithCode(provider.Transient("the step was stopped before it finished", err), provider.CodeTimeout)
			}
		}
	}
	cancel()
	w.progress.Delete(job.ID)
	if err == nil {
		rerr := w.report(job, "complete", map[string]any{"result": result}, lost)
		if rerr == nil {
			log.Info("job completed", "duration_ms", time.Since(start).Milliseconds())
			return
		}
		var ae *apiError
		if !errors.As(rerr, &ae) || ae.Status == 409 {
			log.Error("could not report completion", "err", rerr)
			return
		}
		// The control plane refused the result itself (for example, too large). The step ran, so
		// its outcome is uncertain, not failed: transient says so.
		err = provider.Transient("the step ran but its result was refused", rerr)
	}
	n := provider.Normalize(err)
	var ne *notExecuted
	if errors.As(err, &ne) {
		n.Code = jobs.CodeNotExecuted
	}
	log.Warn("job failed", "class", n.Class, "code", n.Code, "err", err, "duration_ms", time.Since(start).Milliseconds())
	body := map[string]any{"class": n.Class, "code": n.Code, "message": err.Error(), "retry_after_ms": n.RetryAfter.Milliseconds()}
	if rerr := w.report(job, "fail", body, lost); rerr != nil {
		log.Error("could not report failure", "err", rerr)
	}
}

// report delivers a job's outcome, retrying while the control plane is unreachable or failing
// (up to ReportTimeout), so a restart or a network blip does not lose the result of a step that
// already ran. It stops when the lease is lost or the control plane refuses the report.
func (w *Worker) report(job *jobs.Job, outcome string, body any, lost <-chan struct{}) error {
	ctx, cancel := context.WithTimeout(forAttempt(context.Background(), job), w.Cfg.ReportTimeout)
	defer cancel()
	delay := 250 * time.Millisecond
	for {
		select {
		case <-lost:
			return errors.New("lease lost") // another worker owns it now; a report would be rejected
		default:
		}
		err := w.call(ctx, "/worker/v1/jobs/"+job.ID+"/"+outcome, body, nil)
		if err == nil {
			return nil
		}
		var ae *apiError
		if errors.As(err, &ae) && ae.Status < 500 && ae.Status != http.StatusTooManyRequests && ae.Status != http.StatusRequestTimeout {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-lost:
			return err
		case <-time.After(delay):
			delay = min(delay*2, 10*time.Second)
		}
	}
}

// connectionKey extracts the target connection of a job for circuit breaking.
func connectionKey(job *jobs.Job) string {
	var in struct {
		Connection jobs.ConnectionRef `json:"connection"`
	}
	if json.Unmarshal(job.Input, &in) != nil {
		return ""
	}
	return in.Connection.ID
}

func (w *Worker) connection(ctx context.Context, job *jobs.Job, ref jobs.ConnectionRef) (provider.Provider, provider.Connection, error) {
	return w.connectionAs(ctx, job, ref, "")
}

// connectionAs resolves a connection of the job; role "target" asks the broker for the
// job's second (target) connection.
func (w *Worker) connectionAs(ctx context.Context, job *jobs.Job, ref jobs.ConnectionRef, role string) (provider.Provider, provider.Connection, error) {
	p, ok := w.Registry.Get(ref.Provider)
	if !ok {
		return nil, provider.Connection{}, provider.Permanent("provider not installed on this worker: "+ref.Provider, nil)
	}
	conn := provider.Connection{ID: ref.ID, Config: ref.Config}
	// Egress policy (CAP-SEC-018): refuse a destination before its credential is fetched.
	if err := netguard.Current().Preflight(ctx, ref.Config); err != nil {
		return nil, conn, provider.WithCode(provider.Permanent("connection destination refused by the worker egress policy", err), provider.CodeEgressDenied)
	}
	if ref.SecretRef != "" {
		var cred struct {
			Secret string `json:"secret"`
		}
		if err := w.call(ctx, "/worker/v1/jobs/"+job.ID+"/credentials", map[string]any{"role": role}, &cred); err != nil {
			var ae *apiError
			if errors.As(err, &ae) && ae.Status == 424 {
				return nil, conn, provider.Permanent("credential unavailable", err)
			}
			return nil, conn, provider.Transient("credential broker", err)
		}
		conn.Secret = cred.Secret
	}
	return p, conn, nil
}

func (w *Worker) execute(ctx context.Context, job *jobs.Job) (out any, err error) {
	ctx, sp := w.Cfg.Tracer.Start(ctx, "job "+job.Kind, tracing.KindInternal)
	sp.SetAttr("aetherion.job.id", job.ID)
	sp.SetAttr("aetherion.job.kind", job.Kind)
	sp.SetAttr("aetherion.worker.id", w.Cfg.ID)
	defer func() {
		if err != nil {
			sp.Fail(provider.Normalize(err).Code)
		}
		sp.End()
	}()
	return w.executeJob(ctx, job)
}

func (w *Worker) executeJob(ctx context.Context, job *jobs.Job) (any, error) {
	switch job.Kind {
	case jobs.KindDiscovery:
		var in jobs.DiscoveryInput
		if err := json.Unmarshal(job.Input, &in); err != nil {
			return nil, provider.Permanent("bad input", err)
		}
		p, conn, err := w.connection(ctx, job, in.Connection)
		if err != nil {
			return nil, err
		}
		return p.Discover(ctx, conn)
	case jobs.KindConnectionTest:
		var in jobs.DiscoveryInput
		if err := json.Unmarshal(job.Input, &in); err != nil {
			return nil, provider.Permanent("bad input", err)
		}
		p, conn, err := w.connection(ctx, job, in.Connection)
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		return map[string]any{"reachable": true}, p.Health(ctx, conn)
	case jobs.KindChangePlan, jobs.KindChangeApply, jobs.KindChangeVerify:
		var in jobs.ChangeInput
		if err := json.Unmarshal(job.Input, &in); err != nil {
			return nil, provider.Permanent("bad input", err)
		}
		if job.Kind == jobs.KindChangeApply {
			return w.applyChange(ctx, job, in)
		}
		p, conn, err := w.connection(ctx, job, in.Connection)
		if err != nil {
			return nil, err
		}
		if job.Kind == jobs.KindChangePlan {
			return p.Plan(ctx, conn, in.Request)
		}
		return p.Verify(ctx, conn, in.Request)
	case jobs.KindBackupRun:
		return w.runBackup(ctx, job)
	case jobs.KindRestoreRun:
		return w.runRestore(ctx, job)
	case jobs.KindBackupCopy:
		return w.runBackupCopy(ctx, job)
	case jobs.KindBackupRecover:
		return w.runBackupRecover(ctx, job)
	case jobs.KindMigAssess, jobs.KindMigRanges, jobs.KindMigChunk, jobs.KindMigValidate, jobs.KindMigClear, jobs.KindMigProvision:
		return w.runMigration(ctx, job)
	case jobs.KindDataSchema, jobs.KindDataQuery, jobs.KindDataHealth:
		return w.runData(ctx, job)
	case jobs.KindMsgOverview, jobs.KindMsgPeek:
		return w.runMessaging(ctx, job)
	case jobs.KindBenchRun:
		return w.runBench(ctx, job)
	case jobs.KindWorkspace:
		return w.runWorkspace(ctx, job)
	case jobs.KindAgentRun:
		return w.runAgent(ctx, job)
	case jobs.KindDatasetSnap:
		return w.runDatasetSnapshot(ctx, job)
	case jobs.KindWorkImport:
		return w.runWorkImport(ctx, job)
	case jobs.KindPipelineExport:
		return w.runPipelineExport(ctx, job)
	case jobs.KindZoneExport:
		return w.runZoneExport(ctx, job)
	case jobs.KindCoexist:
		return w.runCoexist(ctx, job)
	case jobs.KindDataModel:
		return w.runDataModel(ctx, job)
	case jobs.KindExtInvoke:
		return w.runExtension(ctx, job)
	case jobs.KindTransferRun:
		return w.runTransfer(ctx, job)
	case jobs.KindDeliveryProbe:
		return w.runProbe(ctx, job)
	case jobs.KindTreeInventory, jobs.KindTreeCopy, jobs.KindTreeVerify:
		return w.runTree(ctx, job)
	case jobs.KindRegistrySync, jobs.KindRegistryVerify:
		return w.runRegistry(ctx, job)
	case jobs.KindObsCorrelate:
		return w.runCorrelate(ctx, job)
	case jobs.KindTraining:
		return w.runTraining(ctx, job)
	case jobs.KindDocBuild:
		return w.runDocBuild(ctx, job)
	case jobs.KindAnalysis:
		return w.runAnalysis(ctx, job)
	case jobs.KindFaultExperiment:
		return w.runFaultExperiment(ctx, job)
	case jobs.KindSecretReissue:
		return w.runSecretReissue(ctx, job)
	case jobs.KindEvidenceVaultCopy, jobs.KindEvidenceVaultVerify:
		return w.runEvidenceVault(ctx, job)
	case jobs.KindRepoInit:
		return w.runRepoInit(ctx, job)
	}
	return nil, provider.Permanent("unknown job kind "+job.Kind, nil)
}

// notExecuted marks a failure of change.apply that happened before the provider was asked to
// change anything.
type notExecuted struct{ err error }

func (e *notExecuted) Error() string { return "nothing was executed: " + e.err.Error() }
func (e *notExecuted) Unwrap() error { return e.err }

// applyChange runs an approved change. Everything up to Apply (credentials, egress checks, the
// fresh plan) only reads, so it is retried here; Apply itself is called once. The target is
// planned again right before Apply: if the result is not the approved plan, nothing is run and the
// new plan goes back to be decided on.
func (w *Worker) applyChange(ctx context.Context, job *jobs.Job, in jobs.ChangeInput) (any, error) {
	var p provider.Provider
	var conn provider.Connection
	var fresh *provider.Plan
	prepare := func() error {
		var err error
		if p, conn, err = w.connection(ctx, job, in.Connection); err != nil || in.PlanDigest == "" {
			return err
		}
		fresh, err = p.Plan(ctx, conn, in.Request)
		return err
	}
	for try := 1; ; try++ {
		err := prepare()
		if err == nil {
			break
		}
		if try == 3 || provider.Normalize(err).Class != provider.ClassTransient {
			return nil, &notExecuted{err}
		}
		select {
		case <-ctx.Done():
			return nil, &notExecuted{err}
		case <-time.After(w.Cfg.PollInterval * time.Duration(try)):
		}
	}
	if fresh != nil && fresh.Digest() != in.PlanDigest {
		if fresh.Noop {
			return &jobs.ChangeApplyResult{ApplyResult: provider.ApplyResult{Output: []string{"the target reached the desired state by itself after approval; nothing was run"}}}, nil
		}
		return &jobs.ChangeApplyResult{StalePlan: fresh}, nil
	}
	ar, err := p.Apply(ctx, conn, in.Request)
	if err != nil {
		return nil, err
	}
	return &jobs.ChangeApplyResult{ApplyResult: *ar}, nil
}

// runWorkspace executes one developer-workspace action on its host.
func (w *Worker) runWorkspace(ctx context.Context, job *jobs.Job) (any, error) {
	var in jobs.WorkspaceInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return nil, provider.Permanent("bad input", err)
	}
	p, conn, err := w.connection(ctx, job, in.Connection)
	if err != nil {
		return nil, err
	}
	wh, ok := p.(provider.WorkspaceHost)
	if !ok {
		return nil, provider.Permanent("provider "+in.Connection.Provider+" cannot host workspaces", nil)
	}
	if in.Request.Action == provider.WSEnsure {
		var cred struct {
			Secret string `json:"secret"`
		}
		if err := w.call(ctx, "/worker/v1/jobs/"+job.ID+"/credentials", map[string]any{"role": "workspace"}, &cred); err != nil {
			return nil, provider.Transient("credential broker", err)
		}
		in.Request.Token = cred.Secret
	}
	return wh.Workspace(ctx, conn, in.Request)
}

// runAgent runs an AI agent in the provider's sandbox (CAP-AIF-009). The run token and the
// granted secrets come from the credential broker for this job only and go to the egress
// gate, never into the job result.
func (w *Worker) runAgent(ctx context.Context, job *jobs.Job) (any, error) {
	var in jobs.AgentRunInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return nil, provider.Permanent("bad input", err)
	}
	p, conn, err := w.connection(ctx, job, in.Connection)
	if err != nil {
		return nil, err
	}
	ar, ok := p.(provider.AgentRunner)
	if !ok {
		return nil, provider.Permanent("provider "+in.Connection.Provider+" cannot run sandboxed agents", nil)
	}
	var cred struct {
		Secret  string            `json:"secret"`
		Secrets map[string]string `json:"secrets"`
	}
	if err := w.call(ctx, "/worker/v1/jobs/"+job.ID+"/credentials", map[string]any{"role": "agent_run"}, &cred); err != nil {
		return nil, provider.Permanent("credential broker refused the run", err)
	}
	in.Request.BrokerToken, in.Request.Secrets = cred.Secret, cred.Secrets
	return ar.AgentRun(ctx, conn, in.Request)
}

// runBench runs a benchmark against a connection, or of the worker host itself.
func (w *Worker) runBench(ctx context.Context, job *jobs.Job) (any, error) {
	var in jobs.BenchInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return nil, provider.Permanent("bad input", err)
	}
	if in.Connection == nil {
		res, err := bench.RunHost(ctx, in.Request, "")
		if err != nil && ctx.Err() == nil {
			return nil, provider.Business("%v", err)
		}
		return res, err
	}
	p, conn, err := w.connection(ctx, job, *in.Connection)
	if err != nil {
		return nil, err
	}
	b, ok := p.(provider.Benchmarker)
	if !ok {
		return nil, provider.Permanent("provider "+in.Connection.Provider+" has no benchmarks", nil)
	}
	return b.Bench(ctx, conn, in.Request)
}

// runMessaging browses a broker: an overview or a peek, both reads.
func (w *Worker) runMessaging(ctx context.Context, job *jobs.Job) (any, error) {
	var in jobs.MsgInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return nil, provider.Permanent("bad input", err)
	}
	p, conn, err := w.connection(ctx, job, in.Connection)
	if err != nil {
		return nil, err
	}
	mx, ok := p.(provider.MessagingExplorer)
	if !ok {
		return nil, provider.Permanent("provider "+in.Connection.Provider+" does not support messaging exploration", nil)
	}
	if job.Kind == jobs.KindMsgPeek {
		if in.Peek == nil {
			return nil, provider.Permanent("missing peek request", nil)
		}
		return mx.MsgPeek(ctx, conn, *in.Peek)
	}
	return mx.MsgOverview(ctx, conn)
}

// runData runs a data explorer job. The provider enforces read-only transactions, timeouts,
// row caps and masking on the target itself.
func (w *Worker) runData(ctx context.Context, job *jobs.Job) (any, error) {
	var in jobs.DataInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return nil, provider.Permanent("bad input", err)
	}
	p, conn, err := w.connection(ctx, job, in.Connection)
	if err != nil {
		return nil, err
	}
	dx, ok := p.(provider.DataExplorer)
	if !ok {
		return nil, provider.Permanent("provider "+in.Connection.Provider+" does not support data exploration", nil)
	}
	switch job.Kind {
	case jobs.KindDataSchema:
		req := provider.SchemaRequest{}
		if in.Schema != nil {
			req = *in.Schema
		}
		return dx.DataSchema(ctx, conn, req)
	case jobs.KindDataQuery:
		if in.Query == nil {
			return nil, provider.Permanent("missing query", nil)
		}
		return dx.DataQuery(ctx, conn, *in.Query)
	default:
		return dx.DataHealth(ctx, conn, in.Database)
	}
}
