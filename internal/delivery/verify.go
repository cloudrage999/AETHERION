package delivery

// Deployment verification from outside the cluster (CAP-DEL-012). A verification is a set
// of HTTP probes against the deployed service's public endpoints. A worker in the delivery
// pool runs them, from wherever it is placed (typically outside the cluster the release
// runs in), so the result reflects what users reach: DNS, load balancers, ingress and
// certificates included. With advance set, the verification decides the current step: a
// pass completes it (with the canary health check as usual), a failure fails the deployment
// and rolls it back. A verification that cannot run at all (for example, egress refused)
// changes nothing: no verdict is invented.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/events"
	"github.com/aetherion/aetherion/internal/evidence"
	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/workflow"
	"github.com/aetherion/aetherion/pkg/clip"
)

// Register installs the verification job handlers. Verifications decide deployment steps,
// so they are not replayable.
func (s *Service) Register() {
	s.Engine.Register(jobs.KindDeliveryProbe, workflow.Handler{OnSuccess: s.onProbed, OnFailure: s.onProbeFailed})
}

// Verification is one external verification of a deployment step.
type Verification struct {
	ID           string            `json:"id"`
	DeploymentID string            `json:"deployment_id"`
	StepIndex    int               `json:"step_index"`
	Probes       []jobs.Probe      `json:"probes"`
	Advance      bool              `json:"advance"`
	Status       string            `json:"status"` // running | passed | failed | error
	Results      *jobs.ProbeResult `json:"results,omitempty"`
	Error        *string           `json:"error,omitempty"`
	Outcome      *string           `json:"outcome,omitempty"` // advanced | failed | step_moved | not_advanced
	RunID        *string           `json:"run_id,omitempty"`
	EvidenceID   *string           `json:"evidence_id,omitempty"`
	RequestedBy  string            `json:"requested_by"`
	CreatedAt    time.Time         `json:"created_at"`
	FinishedAt   *time.Time        `json:"finished_at,omitempty"`
}

// VerifyInput requests a verification.
type VerifyInput struct {
	Probes    []jobs.Probe `json:"probes"`
	Advance   bool         `json:"advance"`
	TimeoutMS int          `json:"timeout_ms"`
	// Site runs the probes on the organization's edge agents of that site (CAP-KRN-003),
	// for example from a customer network or another region. Empty: central workers.
	Site string `json:"site"`
}

var siteRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

func validateProbes(in VerifyInput) error {
	if len(in.Probes) == 0 || len(in.Probes) > 10 {
		return bad("between 1 and 10 probes are required")
	}
	if in.Site != "" && !siteRe.MatchString(in.Site) {
		return bad("site must be 1-63 lowercase letters, digits or '-'")
	}
	if in.TimeoutMS < 0 || in.TimeoutMS > 60000 {
		return bad("timeout_ms is at most 60000")
	}
	seen := map[string]bool{}
	for i := range in.Probes {
		p := &in.Probes[i]
		p.Name = strings.TrimSpace(p.Name)
		if p.Name == "" || len(p.Name) > 60 || seen[p.Name] {
			return bad("probe %d needs a unique name of at most 60 characters", i+1)
		}
		seen[p.Name] = true
		u, err := url.Parse(p.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || len(p.URL) > 2000 {
			return bad("probe %s: url must be an http or https URL without credentials", p.Name)
		}
		p.Method = strings.ToUpper(p.Method)
		if p.Method != "" && p.Method != "GET" && p.Method != "HEAD" {
			return bad("probe %s: method must be GET or HEAD", p.Name)
		}
		if p.Method == "HEAD" && p.BodyContains != "" {
			return bad("probe %s: a HEAD probe has no body to check", p.Name)
		}
		if p.Samples < 0 || p.Samples > 20 {
			return bad("probe %s: samples is between 1 and 20", p.Name)
		}
		if p.MaxLatencyMS < 0 || p.MaxLatencyMS > 60000 || len(p.BodyContains) > 200 || len(p.ExpectStatus) > 10 {
			return bad("probe %s: max_latency_ms is at most 60000, body_contains at most 200 characters, expect_status at most 10 codes", p.Name)
		}
		for _, c := range p.ExpectStatus {
			if c < 100 || c > 599 {
				return bad("probe %s: expect_status codes are between 100 and 599", p.Name)
			}
		}
		if p.MinTLSDays < 0 || p.MinTLSDays > 365 || (p.MinTLSDays > 0 && u.Scheme != "https") {
			return bad("probe %s: min_tls_days (at most 365) needs an https URL", p.Name)
		}
	}
	return nil
}

// Verify starts an external verification of a deployment's current step.
func (s *Service) Verify(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, deploymentID string, in VerifyInput) (*Verification, error) {
	if err := validateProbes(in); err != nil {
		return nil, err
	}
	d, err := s.GetDeployment(ctx, tx, deploymentID)
	if err != nil {
		return nil, err
	}
	if d.Status != "in_progress" {
		return nil, conflict("deployment is %s", d.Status)
	}
	if in.Advance {
		var other string
		if err := tx.QueryRow(ctx, `SELECT id::text FROM dl_verifications WHERE deployment_id=$1 AND step_index=$2 AND advance AND status='running'`, d.ID, d.StepIndex).Scan(&other); err == nil {
			return nil, conflict("verification %s already decides this step", other)
		}
	}
	id := ids.New()
	runID, err := s.Engine.StartRun(ctx, tx, tenantID, cellID, "deployment-verification", "deployment:"+d.ID, id, actor)
	if err != nil {
		return nil, err
	}
	pj, _ := json.Marshal(in.Probes)
	if _, err := tx.Exec(ctx, `INSERT INTO dl_verifications (id, tenant_id, cell_id, deployment_id, step_index, probes, advance, status, run_id, requested_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,'running',$8,$9)`, id, tenantID, cellID, d.ID, d.StepIndex, pj, in.Advance, runID, actor); err != nil {
		return nil, err
	}
	if _, err := s.Engine.Enqueue(ctx, tx, workflow.Spec{TenantID: tenantID, CellID: cellID, RunID: runID, Pool: jobs.PoolDelivery, Kind: jobs.KindDeliveryProbe,
		Key: "verification:" + id, MaxAttempts: 2, Site: in.Site, Input: jobs.ProbeInput{VerificationID: id, Probes: in.Probes, TimeoutMS: in.TimeoutMS}}); err != nil {
		return nil, err
	}
	hosts := []string{}
	for _, p := range in.Probes {
		u, _ := url.Parse(p.URL)
		hosts = append(hosts, u.Host)
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "deployment.verification_started", "deployment:"+d.ID,
		map[string]any{"verification_id": id, "step": d.Steps[d.StepIndex].Name, "advance": in.Advance, "hosts": hosts, "site": in.Site}); err != nil {
		return nil, err
	}
	return s.GetVerification(ctx, tx, id)
}

const verifyCols = `id::text, deployment_id::text, step_index, probes, advance, status, results, error, outcome, run_id::text, evidence_id::text, requested_by, created_at, finished_at`

func scanVerification(r pgx.Row) (*Verification, error) {
	v := &Verification{}
	var probes, results []byte
	if err := r.Scan(&v.ID, &v.DeploymentID, &v.StepIndex, &probes, &v.Advance, &v.Status, &results, &v.Error, &v.Outcome, &v.RunID, &v.EvidenceID, &v.RequestedBy, &v.CreatedAt, &v.FinishedAt); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(probes, &v.Probes); err != nil {
		return nil, err
	}
	if len(results) > 0 {
		v.Results = &jobs.ProbeResult{}
		if err := json.Unmarshal(results, v.Results); err != nil {
			return nil, err
		}
	}
	return v, nil
}

// GetVerification returns one verification.
func (s *Service) GetVerification(ctx context.Context, tx pgx.Tx, id string) (*Verification, error) {
	if !ids.Valid(id) {
		return nil, db.ErrNotFound
	}
	v, err := scanVerification(tx.QueryRow(ctx, `SELECT `+verifyCols+` FROM dl_verifications WHERE id=$1`, id))
	return v, db.NotFound(err)
}

// Verifications lists a deployment's verifications, newest first.
func (s *Service) Verifications(ctx context.Context, tx pgx.Tx, deploymentID string, before string) ([]Verification, error) {
	if !ids.Valid(deploymentID) {
		return nil, db.ErrNotFound
	}
	rows, err := tx.Query(ctx, `SELECT `+verifyCols+` FROM dl_verifications WHERE deployment_id=$1 AND ($2='' OR (created_at,id) < (SELECT created_at,id FROM dl_verifications WHERE id=nullif($2,'')::uuid)) ORDER BY created_at DESC, id DESC LIMIT 100`, deploymentID, before)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Verification{}
	for rows.Next() {
		v, err := scanVerification(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *v)
	}
	return out, rows.Err()
}

func summarize(res *jobs.ProbeResult) string {
	parts := []string{}
	for _, p := range res.Probes {
		if p.Passed {
			parts = append(parts, fmt.Sprintf("%s ok (%d/%d, p50 %.0f ms)", p.Name, p.Samples-p.Failures, p.Samples, p.P50MS))
		} else {
			e := ""
			if len(p.Errors) > 0 {
				e = ": " + p.Errors[0]
			}
			parts = append(parts, fmt.Sprintf("%s failed %d/%d%s", p.Name, p.Failures, p.Samples, e))
		}
	}
	return strings.Join(parts, "; ")
}

func (s *Service) onProbed(ctx context.Context, tx pgx.Tx, job *workflow.Job, result json.RawMessage) error {
	var in jobs.ProbeInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return err
	}
	var res jobs.ProbeResult
	if err := json.Unmarshal(result, &res); err != nil {
		return fmt.Errorf("decode probe result: %w", err)
	}
	v, err := scanVerification(tx.QueryRow(ctx, `SELECT `+verifyCols+` FROM dl_verifications WHERE id=$1 FOR UPDATE`, in.VerificationID))
	if err != nil || v.Status != "running" {
		return err
	}
	status := "failed"
	if res.Passed {
		status = "passed"
	}
	pi, _ := evidence.NewItem("probes", v.Probes)
	ri, _ := evidence.NewItem("results", res)
	summary := map[string]any{"verification_id": v.ID, "deployment_id": v.DeploymentID, "step_index": v.StepIndex, "status": status, "summary": summarize(&res)}
	rec, err := s.Evidence.Save(ctx, tx, job.TenantID, job.CellID, &evidence.Bundle{Subject: "deployment:" + v.DeploymentID, Kind: "deployment_verification",
		CreatedAt: s.now(), Items: []evidence.BundleItem{pi, ri}, Summary: summary})
	if err != nil {
		return err
	}
	outcome := "not_advanced"
	if v.Advance {
		outcome, err = s.decide(ctx, tx, job, v, res.Passed, "external verification "+v.ID+": "+summarize(&res))
		if err != nil {
			return err
		}
	}
	rj, _ := json.Marshal(res)
	if _, err := tx.Exec(ctx, `UPDATE dl_verifications SET status=$2, results=$3, outcome=$4, evidence_id=$5, finished_at=now() WHERE id=$1`, v.ID, status, rj, outcome, rec.ID); err != nil {
		return err
	}
	if err := s.Engine.FinishRun(ctx, tx, job.RunID, "succeeded", ""); err != nil {
		return err
	}
	summary["outcome"], summary["evidence_id"] = outcome, rec.ID
	if err := s.audit(ctx, tx, job.TenantID, job.CellID, "system:delivery", "deployment.verification_"+status, "deployment:"+v.DeploymentID, summary); err != nil {
		return err
	}
	_, err = events.Publish(ctx, tx, job.TenantID, job.CellID, "deployment.verification_"+status, job.RunID, job.ID, summary)
	return err
}

// decide applies a verification verdict to the step it was started for, if the deployment
// is still on that step.
func (s *Service) decide(ctx context.Context, tx pgx.Tx, job *workflow.Job, v *Verification, passed bool, note string) (string, error) {
	d, err := s.GetDeployment(ctx, tx, v.DeploymentID)
	if err != nil {
		return "", err
	}
	if d.Status != "in_progress" || d.StepIndex != v.StepIndex {
		return "step_moved", nil
	}
	if len(note) > 1000 {
		note = clip.Text(note, 997) + "..."
	}
	outcome, verdict := "advanced", "succeeded"
	if !passed {
		outcome, verdict = "failed", "failed"
	}
	_, err = s.Advance(ctx, tx, job.TenantID, job.CellID, "system:delivery", d.ID, AdvanceInput{Outcome: verdict, Note: note, verification: v.ID})
	var de *Error
	if errors.As(err, &de) && de.Code == 409 {
		return "step_moved", nil
	}
	if err == nil && passed {
		// A canary can still fail on service health while advancing.
		if after, gerr := s.GetDeployment(ctx, tx, d.ID); gerr == nil && after.Status == "failed" {
			outcome = "failed"
		}
	}
	return outcome, err
}

func (s *Service) onProbeFailed(ctx context.Context, tx pgx.Tx, job *workflow.Job, class, msg string) error {
	var in jobs.ProbeInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return err
	}
	var dep string
	err := tx.QueryRow(ctx, `UPDATE dl_verifications SET status='error', error=$2, outcome='not_advanced', finished_at=now() WHERE id=$1 AND status='running' RETURNING deployment_id::text`, in.VerificationID, msg).Scan(&dep)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := s.Engine.FinishRun(ctx, tx, job.RunID, "failed", msg); err != nil {
		return err
	}
	p := map[string]any{"verification_id": in.VerificationID, "deployment_id": dep, "error": msg, "class": class}
	if err := s.audit(ctx, tx, job.TenantID, job.CellID, "system:delivery", "deployment.verification_error", "deployment:"+dep, p); err != nil {
		return err
	}
	_, err = events.Publish(ctx, tx, job.TenantID, job.CellID, "deployment.verification_error", job.RunID, job.ID, p)
	return err
}
