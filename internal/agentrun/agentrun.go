// Package agentrun runs an organization's AI agents in a sandbox (CAP-AIF-009): a container
// on a route-less network whose only way out is an egress gate that allows the run's
// allowlisted hosts (a subset of the agent's own egress rules) and brokers, by name, only
// the secrets granted to the run. The control plane decides and records; the worker and the
// container host execute. Secret values are resolved at broker time and never stored in a
// job, a run row, a log or an API response.
package agentrun

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/ai"
	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/discovery"
	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/providers"
	"github.com/aetherion/aetherion/internal/secrets"
	"github.com/aetherion/aetherion/internal/workflow"
	"github.com/aetherion/aetherion/pkg/provider"
)

// Error is a domain error with an HTTP status.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func bad(f string, a ...any) error       { return &Error{400, fmt.Sprintf(f, a...)} }
func forbidden(f string, a ...any) error { return &Error{403, fmt.Sprintf(f, a...)} }
func conflict(f string, a ...any) error  { return &Error{409, fmt.Sprintf(f, a...)} }

// Service wires agent runs.
type Service struct {
	DB       *db.DB
	Engine   *workflow.Engine
	Registry *providers.Registry
	Secrets  *secrets.Service
	AI       *ai.Service
}

// Settings is the organization's sandbox: where runs execute and their ceilings.
type Settings struct {
	ConnectionID  string    `json:"connection_id"`
	GateImage     string    `json:"gate_image"`
	UplinkNetwork string    `json:"uplink_network"`
	ImagePrefixes []string  `json:"image_prefixes"`
	MaxCPUs       float64   `json:"max_cpus"`
	MaxMemoryMB   int       `json:"max_memory_mb"`
	MaxTimeoutS   int       `json:"max_timeout_s"`
	UpdatedBy     string    `json:"updated_by,omitempty"`
	UpdatedAt     time.Time `json:"updated_at"`
}

var (
	imageRe  = regexp.MustCompile(`^[a-z0-9]+([._/:@-][a-zA-Z0-9_.-]+)*$`)
	netRe    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)
	secretRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	envRe    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
)

// GetSettings returns the sandbox settings, or a 404-style error when none are set.
func (s *Service) GetSettings(ctx context.Context, tx pgx.Tx) (*Settings, error) {
	var st Settings
	err := tx.QueryRow(ctx, `SELECT connection_id::text, gate_image, uplink_network, image_prefixes, max_cpus::float8, max_memory_mb, max_timeout_s, updated_by, updated_at
		FROM agent_sandbox_settings`).Scan(&st.ConnectionID, &st.GateImage, &st.UplinkNetwork, &st.ImagePrefixes, &st.MaxCPUs, &st.MaxMemoryMB, &st.MaxTimeoutS, &st.UpdatedBy, &st.UpdatedAt)
	if err == pgx.ErrNoRows {
		return nil, &Error{404, "the agent sandbox is not configured"}
	}
	return &st, err
}

// PutSettings stores the sandbox settings.
func (s *Service) PutSettings(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in Settings) (*Settings, error) {
	if _, err := s.conn(ctx, tx, in.ConnectionID); err != nil {
		return nil, err
	}
	if !imageRe.MatchString(in.GateImage) {
		return nil, bad("gate_image is required (the aeth-worker image)")
	}
	if in.UplinkNetwork == "" {
		in.UplinkNetwork = "bridge"
	}
	if !netRe.MatchString(in.UplinkNetwork) || in.UplinkNetwork == "host" || in.UplinkNetwork == "none" {
		return nil, bad("uplink_network must name a Docker network (not host or none)")
	}
	if len(in.ImagePrefixes) == 0 {
		return nil, bad("image_prefixes must list the agent images runs may use")
	}
	for _, p := range in.ImagePrefixes {
		if p == "" || strings.ContainsAny(p, " \t") {
			return nil, bad("invalid image prefix %q", p)
		}
	}
	if in.MaxCPUs <= 0 || in.MaxCPUs > 16 || in.MaxMemoryMB < 32 || in.MaxMemoryMB > 65536 || in.MaxTimeoutS < 1 || in.MaxTimeoutS > 21600 {
		return nil, bad("max_cpus (0-16], max_memory_mb [32, 65536] and max_timeout_s [1, 21600] are required")
	}
	if _, err := tx.Exec(ctx, `INSERT INTO agent_sandbox_settings (tenant_id, cell_id, connection_id, gate_image, uplink_network, image_prefixes, max_cpus, max_memory_mb, max_timeout_s, updated_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT (tenant_id) DO UPDATE SET connection_id=EXCLUDED.connection_id, gate_image=EXCLUDED.gate_image,
		uplink_network=EXCLUDED.uplink_network, image_prefixes=EXCLUDED.image_prefixes, max_cpus=EXCLUDED.max_cpus, max_memory_mb=EXCLUDED.max_memory_mb,
		max_timeout_s=EXCLUDED.max_timeout_s, updated_by=EXCLUDED.updated_by, updated_at=now()`,
		tenantID, cellID, in.ConnectionID, in.GateImage, in.UplinkNetwork, in.ImagePrefixes, in.MaxCPUs, in.MaxMemoryMB, in.MaxTimeoutS, actor); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "user", "ai.agent_sandbox.updated", "agent_sandbox", map[string]any{"connection_id": in.ConnectionID,
		"gate_image": in.GateImage, "uplink_network": in.UplinkNetwork, "image_prefixes": in.ImagePrefixes}); err != nil {
		return nil, err
	}
	return s.GetSettings(ctx, tx)
}

func (s *Service) conn(ctx context.Context, tx pgx.Tx, id string) (*discovery.Connection, error) {
	if !ids.Valid(id) {
		return nil, bad("connection_id is not valid")
	}
	c, err := (&discovery.Service{Registry: s.Registry}).Get(ctx, tx, id)
	if err != nil {
		return nil, bad("connection not found")
	}
	if c.Status == "retired" {
		return nil, conflict("connection %s is retired", c.Name)
	}
	p, ok := s.Registry.Get(c.Provider)
	if !ok {
		return nil, bad("connection provider %s is not available", c.Provider)
	}
	if _, ok := p.(provider.AgentRunner); !ok {
		return nil, bad("provider %s cannot run sandboxed agents", c.Provider)
	}
	return c, nil
}

// Input starts a run.
type Input struct {
	Image   string            `json:"image"`
	Command []string          `json:"command"`
	Env     map[string]string `json:"env"`
	// Egress narrows the agent's own egress rules for this run; empty means all of them.
	Egress []string `json:"egress"`
	// Secrets grants secrets to the run by name: each value is a secret reference
	// (env:NAME, vault:..., ...), resolved only when the worker starts the run.
	Secrets  map[string]string `json:"secrets"`
	CPUs     float64           `json:"cpus"`
	MemoryMB int               `json:"memory_mb"`
	TimeoutS int               `json:"timeout_s"`
}

// Run is one sandboxed agent run.
type Run struct {
	ID         string          `json:"id"`
	AgentID    string          `json:"agent_id"`
	WorkflowID *string         `json:"workflow_id,omitempty"`
	Step       int             `json:"step"`
	Image      string          `json:"image"`
	Command    []string        `json:"command"`
	Egress     []string        `json:"egress"`
	Secrets    []string        `json:"secrets"` // names only
	CPUs       float64         `json:"cpus"`
	MemoryMB   int             `json:"memory_mb"`
	TimeoutS   int             `json:"timeout_s"`
	Status     string          `json:"status"`
	Result     json.RawMessage `json:"result,omitempty"`
	Error      *string         `json:"error,omitempty"`
	CreatedBy  string          `json:"created_by"`
	CreatedAt  time.Time       `json:"created_at"`
	FinishedAt *time.Time      `json:"finished_at,omitempty"`
}

const runCols = `id::text, agent_id::text, workflow_id::text, step, image, command, egress, secret_refs, cpus::float8, memory_mb, timeout_s, status, result, error, created_by, created_at, finished_at`

func scanRun(r pgx.Row) (*Run, error) {
	var x Run
	var refs map[string]string
	if err := r.Scan(&x.ID, &x.AgentID, &x.WorkflowID, &x.Step, &x.Image, &x.Command, &x.Egress, &refs, &x.CPUs, &x.MemoryMB, &x.TimeoutS, &x.Status, &x.Result, &x.Error,
		&x.CreatedBy, &x.CreatedAt, &x.FinishedAt); err != nil {
		return nil, err
	}
	x.Secrets = make([]string, 0, len(refs))
	for k := range refs {
		x.Secrets = append(x.Secrets, k)
	}
	slices.Sort(x.Secrets)
	return &x, nil
}

// Get returns a run.
func (s *Service) Get(ctx context.Context, tx pgx.Tx, id string) (*Run, error) {
	if !ids.Valid(id) {
		return nil, &Error{404, "not found"}
	}
	r, err := scanRun(tx.QueryRow(ctx, `SELECT `+runCols+` FROM agent_runs WHERE id=$1`, id))
	if err != nil {
		return nil, db.NotFound(err)
	}
	return r, nil
}

// List returns an agent's runs, newest first.
func (s *Service) List(ctx context.Context, tx pgx.Tx, agentID string, before string) ([]Run, error) {
	rows, err := tx.Query(ctx, `SELECT `+runCols+` FROM agent_runs WHERE agent_id::text=$1 AND ($2='' OR (created_at,id) < (SELECT created_at,id FROM agent_runs WHERE id=nullif($2,'')::uuid)) ORDER BY created_at DESC, id DESC LIMIT 200`, agentID, before)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Run{}
	for rows.Next() {
		r, err := scanRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

// usable reports why the agent may not act now ("" when it may).
func (s *Service) usable(ctx context.Context, tx pgx.Tx, a *ai.Agent) (string, error) {
	switch {
	case a.Status != "active":
		return "agent is " + a.Status, nil
	case !a.ExpiresAt.After(time.Now()):
		return "agent has expired", nil
	}
	pol, err := s.AI.GetPolicy(ctx, tx)
	if err != nil {
		return "", err
	}
	if pol.KillSwitch {
		return "the organization's AI kill switch is engaged", nil
	}
	return "", nil
}

// allowedBy reports whether a run egress entry is covered by the agent's rules.
func allowedBy(entry string, rules []string) bool {
	entry = strings.ToLower(entry)
	for _, r := range rules {
		r = strings.ToLower(r)
		if r == entry {
			return true
		}
		if suf, ok := strings.CutPrefix(r, "*."); ok && !strings.HasPrefix(entry, "*.") && strings.HasSuffix(entry, "."+suf) {
			return true
		}
		if suf, ok := strings.CutPrefix(r, "*."); ok && strings.HasPrefix(entry, "*.") && strings.HasSuffix(entry[1:], "."+suf) {
			return true
		}
	}
	return false
}

// prepared is a validated run, ready to queue.
type prepared struct {
	agent *ai.Agent
	st    *Settings
	conn  *discovery.Connection
	in    Input
}

// prepare validates a run of the agent against the agent, the kill switch and the sandbox.
func (s *Service) prepare(ctx context.Context, tx pgx.Tx, agentID string, in Input) (*prepared, error) {
	a, err := s.AI.GetAgent(ctx, tx, agentID)
	if err != nil {
		return nil, err
	}
	why, err := s.usable(ctx, tx, a)
	if err != nil {
		return nil, err
	}
	if why != "" {
		return nil, forbidden("%s", why)
	}
	st, err := s.GetSettings(ctx, tx)
	if err != nil {
		return nil, err
	}
	c, err := s.conn(ctx, tx, st.ConnectionID)
	if err != nil {
		return nil, err
	}
	if !imageRe.MatchString(in.Image) {
		return nil, bad("image is required")
	}
	if !slices.ContainsFunc(st.ImagePrefixes, func(p string) bool { return strings.HasPrefix(in.Image, p) }) {
		return nil, forbidden("image %s is not on the sandbox's image list", in.Image)
	}
	if len(in.Command) > 64 {
		return nil, bad("command has at most 64 arguments")
	}
	for k, v := range in.Env {
		if !envRe.MatchString(k) || strings.HasPrefix(strings.ToUpper(k), "AETH_") || strings.Contains(strings.ToLower(k), "proxy") || len(v) > 4096 {
			return nil, bad("env %s is not allowed", k)
		}
	}
	if len(in.Egress) == 0 {
		in.Egress = a.Egress
	}
	for _, e := range in.Egress {
		if !allowedBy(e, a.Egress) {
			return nil, forbidden("egress %s is outside the agent's egress rules", e)
		}
	}
	if in.Secrets == nil {
		in.Secrets = map[string]string{}
	}
	if len(in.Secrets) > 32 {
		return nil, bad("at most 32 secrets")
	}
	for name, ref := range in.Secrets {
		if !secretRe.MatchString(name) {
			return nil, bad("secret name %q must be lowercase letters, digits, dashes or underscores", name)
		}
		if ref == "" || !secrets.ValidRef(ref) {
			return nil, bad("secret %s needs a valid secret reference", name)
		}
	}
	if in.CPUs == 0 {
		in.CPUs = min(0.5, st.MaxCPUs)
	}
	if in.MemoryMB == 0 {
		in.MemoryMB = min(256, st.MaxMemoryMB)
	}
	if in.TimeoutS == 0 {
		in.TimeoutS = min(300, st.MaxTimeoutS)
	}
	if in.CPUs < 0 || in.CPUs > st.MaxCPUs || in.MemoryMB < 32 || in.MemoryMB > st.MaxMemoryMB || in.TimeoutS < 1 || in.TimeoutS > st.MaxTimeoutS {
		return nil, bad("cpus, memory_mb and timeout_s must be within the sandbox's limits (%.2g CPUs, %d MB, %d s)", st.MaxCPUs, st.MaxMemoryMB, st.MaxTimeoutS)
	}
	if in.Command == nil {
		in.Command = []string{}
	}
	return &prepared{agent: a, st: st, conn: c, in: in}, nil
}

// Start validates and queues a run of the agent.
func (s *Service) Start(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, agentID string, in Input, corrID string) (*Run, error) {
	p, err := s.prepare(ctx, tx, agentID, in)
	if err != nil {
		return nil, err
	}
	return s.launch(ctx, tx, tenantID, cellID, actor, p, "", "", 0, corrID)
}

// launch queues a prepared run; workflowID and step place it in an agent workflow.
func (s *Service) launch(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, p *prepared, input, workflowID string, step int, corrID string) (*Run, error) {
	a, st, c, in := p.agent, p.st, p.conn, p.in
	tok := make([]byte, 32)
	if _, err := rand.Read(tok); err != nil {
		return nil, err
	}
	id := ids.New()
	nonce, ct, err := s.Secrets.Seal([]byte(hex.EncodeToString(tok)), "agent_run:"+id)
	if err != nil {
		return nil, err
	}
	runID, err := s.Engine.StartRun(ctx, tx, tenantID, cellID, "ai.agent_run", "agent_run:"+id, corrID, actor)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO agent_runs (id, tenant_id, cell_id, agent_id, image, command, egress, secret_refs, cpus, memory_mb, timeout_s, token_nonce, token_ct, run_id, created_by, workflow_id, step)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,NULLIF($16,'')::uuid,$17)`, id, tenantID, cellID, a.ID, in.Image, in.Command, in.Egress, in.Secrets, in.CPUs, in.MemoryMB, in.TimeoutS,
		nonce, ct, runID, actor, workflowID, step); err != nil {
		return nil, err
	}
	req := provider.AgentRunRequest{Name: "r" + strings.ReplaceAll(id, "-", "")[:20], Image: in.Image, Command: in.Command, Env: in.Env, Allow: in.Egress,
		GateImage: st.GateImage, UplinkNetwork: st.UplinkNetwork, CPUs: in.CPUs, MemoryMB: in.MemoryMB, Pids: 256, Timeout: time.Duration(in.TimeoutS) * time.Second, Input: input}
	if _, err := s.Engine.Enqueue(ctx, tx, workflow.Spec{TenantID: tenantID, CellID: cellID, RunID: runID, Pool: jobs.PoolData, Kind: jobs.KindAgentRun,
		Key: "agent_run:" + id, Input: jobs.AgentRunInput{AgentRunID: id, Connection: c.Ref(), Request: req}, MaxAttempts: 1}); err != nil {
		return nil, err
	}
	names := make([]string, 0, len(in.Secrets))
	for k := range in.Secrets {
		names = append(names, k)
	}
	slices.Sort(names)
	payload := map[string]any{"agent_id": a.ID, "agent": a.Name, "image": in.Image, "egress": in.Egress, "secrets": names}
	if workflowID != "" {
		payload["workflow_id"], payload["step"], payload["input_bytes"] = workflowID, step, len(input)
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "user", "ai.agent_run.started", "agent_run:"+id, payload); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

// Broker returns the run token and the granted secret values for a leased agent-run job. It
// re-checks the agent and the kill switch, so a run queued before a revocation never starts,
// and it records which names were issued (never the values).
func (s *Service) Broker(ctx context.Context, tenantID, cellID, worker string, input json.RawMessage) (string, map[string]string, error) {
	var in jobs.AgentRunInput
	if err := json.Unmarshal(input, &in); err != nil || !ids.Valid(in.AgentRunID) {
		return "", nil, bad("job has no agent run")
	}
	var tok string
	var refs map[string]string
	var agentID string
	err := s.DB.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var nonce, ct []byte
		if err := tx.QueryRow(ctx, `SELECT agent_id::text, secret_refs, token_nonce, token_ct FROM agent_runs WHERE id=$1 AND status='queued'`, in.AgentRunID).
			Scan(&agentID, &refs, &nonce, &ct); err != nil {
			return db.NotFound(err)
		}
		a, err := s.AI.GetAgent(ctx, tx, agentID)
		if err != nil {
			return err
		}
		why, err := s.usable(ctx, tx, a)
		if err != nil {
			return err
		}
		if why != "" {
			_, _ = audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: "worker:" + worker, ActorKind: "worker", Action: "credential.issued",
				Target: "agent_run:" + in.AgentRunID, Outcome: "denied", Payload: map[string]any{"reason": why}})
			return forbidden("%s", why)
		}
		b, err := s.Secrets.Open(nonce, ct, "agent_run:"+in.AgentRunID)
		tok = string(b)
		return err
	})
	if err != nil {
		return "", nil, err
	}
	vals := make(map[string]string, len(refs))
	names := make([]string, 0, len(refs))
	for name, ref := range refs {
		v, err := s.Secrets.Resolve(ctx, tenantID, ref)
		if err != nil {
			return "", nil, &Error{424, "secret " + name + " is unavailable"}
		}
		vals[name] = v
		names = append(names, name)
	}
	slices.Sort(names)
	_ = s.DB.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: "worker:" + worker, ActorKind: "worker", Action: "credential.issued",
			Target: "agent_run:" + in.AgentRunID, Outcome: "success", Payload: map[string]any{"role": "agent_run", "secrets": names}})
		return err
	})
	return tok, vals, nil
}

// Register installs the job handlers.
func (s *Service) Register() {
	s.Engine.Register(jobs.KindAgentRun, workflow.Handler{OnSuccess: s.onDone, OnFailure: s.onFailed})
}

func (s *Service) onDone(ctx context.Context, tx pgx.Tx, job *workflow.Job, result json.RawMessage) error {
	var in jobs.AgentRunInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return err
	}
	var res provider.AgentRunResult
	if err := json.Unmarshal(result, &res); err != nil {
		return err
	}
	status := "succeeded"
	switch {
	case res.TimedOut:
		status = "timed_out"
	case res.ExitCode != 0 || res.OOMKilled:
		status = "failed"
	}
	denied, secretsServed := 0, 0
	for _, e := range res.Egress {
		if !e.Allowed {
			denied++
		} else if e.Kind == "secret" {
			secretsServed++
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE agent_runs SET status=$2, result=$3, finished_at=now() WHERE id=$1`, in.AgentRunID, status, result); err != nil {
		return err
	}
	if err := s.audit(ctx, tx, job.TenantID, job.CellID, "system", "system", "ai.agent_run.finished", "agent_run:"+in.AgentRunID, map[string]any{"status": status,
		"exit_code": res.ExitCode, "egress_denied": denied, "secrets_served": secretsServed}); err != nil {
		return err
	}
	runStatus := "succeeded"
	if status != "succeeded" {
		runStatus = "failed"
	}
	if err := s.Engine.FinishRun(ctx, tx, job.RunID, runStatus, ""); err != nil {
		return err
	}
	return s.stepFinished(ctx, tx, job.TenantID, job.CellID, in.AgentRunID)
}

func (s *Service) onFailed(ctx context.Context, tx pgx.Tx, job *workflow.Job, class, msg string) error {
	var in jobs.AgentRunInput
	_ = json.Unmarshal(job.Input, &in)
	if _, err := tx.Exec(ctx, `UPDATE agent_runs SET status='error', error=$2, finished_at=now() WHERE id=$1 AND status='queued'`, in.AgentRunID, msg); err != nil {
		return err
	}
	if err := s.Engine.FinishRun(ctx, tx, job.RunID, "failed", msg); err != nil {
		return err
	}
	return s.stepFinished(ctx, tx, job.TenantID, job.CellID, in.AgentRunID)
}

func (s *Service) audit(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, kind, action, target string, payload map[string]any) error {
	_, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: kind, Action: action, Target: target, Outcome: "success", Payload: payload})
	return err
}
