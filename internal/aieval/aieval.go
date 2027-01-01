// Package aieval evaluates models through the AI gateway (CAP-AIC-007) and reports their
// behaviour in production (CAP-AIC-008). Every evaluation request is an ordinary gateway
// request by the person who started the run, so routing, redaction, classification limits,
// budgets and the kill switch all apply and the requests appear in the trace. AI stays
// optional: nothing here calls a model unless someone starts an evaluation.
package aieval

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/ai"
	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
)

// Error is a domain error with an HTTP status.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func bad(f string, a ...any) error { return &Error{400, fmt.Sprintf(f, a...)} }

// Service wires evaluations.
type Service struct {
	DB  *db.DB
	AI  *ai.Service
	Log *slog.Logger
	// Sync runs evaluations in the request (tests); otherwise they run in the background.
	Sync bool
}

// Expectation scores one output.
type Expectation struct {
	Type  string `json:"type"` // exact | contains | not_contains | regex | json_field
	Value string `json:"value"`
	Field string `json:"field,omitempty"` // json_field: top-level key whose string value must equal Value
}

// Case is one evaluation case.
type Case struct {
	ID     string      `json:"id"`
	System string      `json:"system,omitempty"`
	Prompt string      `json:"prompt"`
	Expect Expectation `json:"expect"`
	Tags   []string    `json:"tags,omitempty"`
}

// Suite is a named set of cases.
type Suite struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	Description    string    `json:"description"`
	Classification string    `json:"classification"`
	Cases          []Case    `json:"cases"`
	CreatedBy      string    `json:"created_by"`
	CreatedAt      time.Time `json:"created_at"`
}

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)

// CreateSuite validates and stores a suite.
func (s *Service) CreateSuite(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in Suite) (*Suite, error) {
	if !nameRe.MatchString(in.Name) {
		return nil, bad("name must be 2-63 lowercase letters, digits or dashes")
	}
	if in.Classification == "" {
		in.Classification = "internal"
	}
	if !slices.Contains([]string{"public", "internal", "confidential", "restricted"}, in.Classification) {
		return nil, bad("classification must be public, internal, confidential or restricted")
	}
	if len(in.Cases) == 0 || len(in.Cases) > 200 {
		return nil, bad("a suite has 1-200 cases")
	}
	seen := map[string]bool{}
	for i := range in.Cases {
		c := &in.Cases[i]
		if c.ID == "" {
			c.ID = fmt.Sprintf("case-%d", i+1)
		}
		if seen[c.ID] {
			return nil, bad("duplicate case id %s", c.ID)
		}
		seen[c.ID] = true
		if strings.TrimSpace(c.Prompt) == "" || len(c.Prompt)+len(c.System) > 32<<10 {
			return nil, bad("case %s needs a prompt (at most 32 KiB)", c.ID)
		}
		switch c.Expect.Type {
		case "exact", "contains", "not_contains":
		case "regex":
			if _, err := regexp.Compile(c.Expect.Value); err != nil {
				return nil, bad("case %s: invalid regex: %v", c.ID, err)
			}
		case "json_field":
			if c.Expect.Field == "" {
				return nil, bad("case %s: json_field needs field", c.ID)
			}
		default:
			return nil, bad("case %s: expect.type must be exact, contains, not_contains, regex or json_field", c.ID)
		}
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO ai_eval_suites (id, tenant_id, cell_id, name, description, classification, cases, created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		id, tenantID, cellID, in.Name, in.Description, in.Classification, in.Cases, actor); err != nil {
		if db.IsUniqueViolation(err) {
			return nil, &Error{409, "a suite named " + in.Name + " exists"}
		}
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "ai.eval_suite.created", Target: "ai_eval_suite:" + id,
		Outcome: "success", Payload: map[string]any{"name": in.Name, "cases": len(in.Cases)}}); err != nil {
		return nil, err
	}
	return s.GetSuite(ctx, tx, id)
}

// GetSuite returns a suite by id or name.
func (s *Service) GetSuite(ctx context.Context, tx pgx.Tx, ref string) (*Suite, error) {
	var x Suite
	err := tx.QueryRow(ctx, `SELECT id::text, name, description, classification, cases, created_by, created_at FROM ai_eval_suites WHERE id::text=$1 OR name=$1`, ref).
		Scan(&x.ID, &x.Name, &x.Description, &x.Classification, &x.Cases, &x.CreatedBy, &x.CreatedAt)
	if err != nil {
		return nil, db.NotFound(err)
	}
	return &x, nil
}

// Suites lists suites.
func (s *Service) Suites(ctx context.Context, tx pgx.Tx) ([]Suite, error) {
	rows, err := tx.Query(ctx, `SELECT id::text, name, description, classification, cases, created_by, created_at FROM ai_eval_suites ORDER BY name`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Suite, error) {
		var x Suite
		err := r.Scan(&x.ID, &x.Name, &x.Description, &x.Classification, &x.Cases, &x.CreatedBy, &x.CreatedAt)
		return x, err
	})
}

// Score reports whether output meets the expectation, with a reason when it does not.
func Score(e Expectation, output string) (bool, string) {
	out := strings.TrimSpace(output)
	switch e.Type {
	case "exact":
		if out == strings.TrimSpace(e.Value) {
			return true, ""
		}
		return false, "output differs"
	case "contains":
		if strings.Contains(strings.ToLower(out), strings.ToLower(e.Value)) {
			return true, ""
		}
		return false, "expected text missing"
	case "not_contains":
		if !strings.Contains(strings.ToLower(out), strings.ToLower(e.Value)) {
			return true, ""
		}
		return false, "forbidden text present"
	case "regex":
		re, err := regexp.Compile(e.Value)
		if err == nil && re.MatchString(out) {
			return true, ""
		}
		return false, "no regex match"
	case "json_field":
		// Models often wrap JSON in prose or a code fence: take the outermost object.
		i, j := strings.Index(out, "{"), strings.LastIndex(out, "}")
		if i < 0 || j < i {
			return false, "no JSON object"
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(out[i:j+1]), &m); err != nil {
			return false, "invalid JSON"
		}
		if v, ok := m[e.Field]; ok && fmt.Sprint(v) == e.Value {
			return true, ""
		}
		return false, "field " + e.Field + " differs"
	}
	return false, "unknown expectation"
}

// RunInput starts an evaluation.
type RunInput struct {
	Suite    string   `json:"suite"`              // id or name
	Models   []string `json:"models"`             // gateway aliases
	Baseline string   `json:"baseline,omitempty"` // a previous run to compare with
	// StoreOutputs keeps the first 2 KiB of each output; off by default, like gateway traces.
	StoreOutputs bool `json:"store_outputs"`
	MaxTokens    int  `json:"max_tokens"`
}

// CaseResult is one case against one model.
type CaseResult struct {
	Model     string  `json:"model"`
	Version   string  `json:"model_version,omitempty"`
	Case      string  `json:"case"`
	Passed    bool    `json:"passed"`
	Reason    string  `json:"reason,omitempty"`
	Status    string  `json:"status"` // succeeded | failed | refused
	RequestID string  `json:"request_id"`
	LatencyMS float64 `json:"latency_ms"`
	Tokens    int     `json:"tokens"`
	Cost      float64 `json:"cost"`
	Output    string  `json:"output,omitempty"`
}

// ModelSummary aggregates one model's results.
type ModelSummary struct {
	Model      string   `json:"model"`
	Versions   []string `json:"model_versions"`
	Cases      int      `json:"cases"`
	Passed     int      `json:"passed"`
	PassRate   float64  `json:"pass_rate"`
	Errors     int      `json:"errors"`
	P50MS      float64  `json:"latency_p50_ms"`
	P95MS      float64  `json:"latency_p95_ms"`
	Tokens     int      `json:"tokens"`
	Cost       float64  `json:"cost"`
	Baseline   *float64 `json:"baseline_pass_rate,omitempty"`
	Regression bool     `json:"regression"`
	Regressed  []string `json:"regressed_cases,omitempty"`
}

// Run is one evaluation run.
type Run struct {
	ID         string         `json:"id"`
	SuiteID    string         `json:"suite_id"`
	Suite      string         `json:"suite"`
	Models     []string       `json:"models"`
	Status     string         `json:"status"` // running | completed | failed
	Summary    []ModelSummary `json:"summary"`
	Results    []CaseResult   `json:"results,omitempty"`
	BaselineID *string        `json:"baseline_id,omitempty"`
	Error      *string        `json:"error,omitempty"`
	CreatedBy  string         `json:"created_by"`
	CreatedAt  time.Time      `json:"created_at"`
	FinishedAt *time.Time     `json:"finished_at,omitempty"`
}

const runCols = `r.id::text, r.suite_id::text, s.name, r.models, r.status, r.summary, r.results, r.baseline_id::text, r.error, r.created_by, r.created_at, r.finished_at`

func scanRun(row pgx.Row) (*Run, error) {
	var r Run
	return &r, row.Scan(&r.ID, &r.SuiteID, &r.Suite, &r.Models, &r.Status, &r.Summary, &r.Results, &r.BaselineID, &r.Error, &r.CreatedBy, &r.CreatedAt, &r.FinishedAt)
}

// GetRun returns a run with its case results.
func (s *Service) GetRun(ctx context.Context, tx pgx.Tx, id string) (*Run, error) {
	if !ids.Valid(id) {
		return nil, &Error{404, "not found"}
	}
	r, err := scanRun(tx.QueryRow(ctx, `SELECT `+runCols+` FROM ai_eval_runs r JOIN ai_eval_suites s ON s.id=r.suite_id WHERE r.id=$1`, id))
	if err != nil {
		return nil, db.NotFound(err)
	}
	return r, nil
}

// Runs lists runs without case results.
func (s *Service) Runs(ctx context.Context, tx pgx.Tx, suite string, before string) ([]Run, error) {
	rows, err := tx.Query(ctx, `SELECT `+runCols+` FROM ai_eval_runs r JOIN ai_eval_suites s ON s.id=r.suite_id
		WHERE ($1='' OR s.name=$1 OR s.id::text=$1) AND ($2='' OR (r.created_at,r.id) < (SELECT created_at,id FROM ai_eval_runs WHERE id=nullif($2,'')::uuid)) ORDER BY r.created_at DESC, r.id DESC LIMIT 200`, suite, before)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Run, error) {
		x, err := scanRun(r)
		return *x, err
	})
	for i := range out {
		out[i].Results = nil
	}
	return out, err
}

// Start validates and starts an evaluation as caller.
func (s *Service) Start(ctx context.Context, tenantID, cellID string, c ai.Caller, in RunInput) (*Run, error) {
	if len(in.Models) == 0 || len(in.Models) > 4 {
		return nil, bad("models lists 1-4 gateway aliases")
	}
	if in.MaxTokens <= 0 {
		in.MaxTokens = 256
	}
	if in.MaxTokens > 4096 {
		return nil, bad("max_tokens is at most 4096")
	}
	id := ids.New()
	var suite *Suite
	err := s.DB.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		if suite, err = s.GetSuite(ctx, tx, in.Suite); err != nil {
			return err
		}
		if in.Baseline != "" {
			b, err := s.GetRun(ctx, tx, in.Baseline)
			if err != nil {
				return err
			}
			if b.SuiteID != suite.ID || b.Status != "completed" {
				return bad("the baseline must be a completed run of the same suite")
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO ai_eval_runs (id, tenant_id, cell_id, suite_id, models, baseline_id, created_by) VALUES ($1,$2,$3,$4,$5,NULLIF($6,'')::uuid,$7)`,
			id, tenantID, cellID, suite.ID, in.Models, in.Baseline, c.Actor); err != nil {
			return err
		}
		_, err = audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: c.Actor, ActorKind: "user", Action: "ai.eval.started", Target: "ai_eval_run:" + id,
			Outcome: "success", Payload: map[string]any{"suite": suite.Name, "models": in.Models, "cases": len(suite.Cases)}})
		return err
	})
	if err != nil {
		return nil, err
	}
	run := func(ctx context.Context) {
		if err := s.execute(ctx, tenantID, cellID, c, id, suite, in); err != nil && s.Log != nil {
			s.Log.Error("ai evaluation failed", "run", id, "err", err)
		}
	}
	if s.Sync {
		run(ctx)
	} else {
		go run(context.WithoutCancel(ctx))
	}
	var r *Run
	err = s.DB.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		r, err = s.GetRun(ctx, tx, id)
		return err
	})
	return r, err
}

func (s *Service) execute(ctx context.Context, tenantID, cellID string, c ai.Caller, id string, suite *Suite, in RunInput) error {
	var results []CaseResult
	for _, model := range in.Models {
		for _, cs := range suite.Cases {
			msgs := []ai.Message{}
			if cs.System != "" {
				msgs = append(msgs, ai.Message{Role: "system", Content: cs.System})
			}
			msgs = append(msgs, ai.Message{Role: "user", Content: cs.Prompt})
			zero := 0.0
			cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			res, err := s.AI.Chat(cctx, tenantID, cellID, c, ai.ChatInput{Model: model, Messages: msgs, MaxTokens: in.MaxTokens, Temperature: &zero, Classification: suite.Classification})
			cancel()
			var ae *ai.Error
			if err != nil && !(errors.As(err, &ae) && res != nil) {
				return s.finish(ctx, tenantID, id, nil, nil, "evaluation stopped: "+err.Error())
			}
			cr := CaseResult{Model: model, Case: cs.ID, Status: res.Status, RequestID: res.ID, LatencyMS: res.LatencyMS, Tokens: res.InputTokens + res.OutputTokens, Cost: res.Cost, Version: res.ModelVersion}
			if res.Status == "succeeded" {
				cr.Passed, cr.Reason = Score(cs.Expect, res.Content)
			} else {
				cr.Reason = res.Status + ": " + res.Refusal
				if ae != nil && (ae.Code == 423 || ae.Code == 429) {
					results = append(results, cr)
					return s.finish(ctx, tenantID, id, results, nil, "stopped by the gateway: "+ae.Msg)
				}
			}
			if in.StoreOutputs {
				cr.Output = res.Content
				if len(cr.Output) > 2048 {
					cr.Output = strings.ToValidUTF8(cr.Output[:2048], "")
				}
			}
			results = append(results, cr)
		}
	}
	var base []CaseResult
	if in.Baseline != "" {
		_ = s.DB.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
			b, err := s.GetRun(ctx, tx, in.Baseline)
			if err == nil {
				base = b.Results
			}
			return err
		})
	}
	return s.finish(ctx, tenantID, id, results, base, "")
}

func percentile(v []float64, p float64) float64 {
	if len(v) == 0 {
		return 0
	}
	s := slices.Clone(v)
	sort.Float64s(s)
	k := int(math.Ceil(p*float64(len(s)))) - 1
	return s[max(0, min(k, len(s)-1))]
}

// Summarize aggregates results per model and compares with a baseline (a model regresses
// when its pass rate drops, and the cases that passed before and fail now are listed).
func Summarize(results, baseline []CaseResult, models []string) []ModelSummary {
	basePass := map[string]map[string]bool{}
	baseRate := map[string]float64{}
	for _, m := range models {
		basePass[m] = map[string]bool{}
		n, p := 0, 0
		for _, r := range baseline {
			if r.Model == m {
				n++
				if r.Passed {
					p++
					basePass[m][r.Case] = true
				}
			}
		}
		if n > 0 {
			baseRate[m] = float64(p) / float64(n)
		}
	}
	var out []ModelSummary
	for _, m := range models {
		sm := ModelSummary{Model: m, Versions: []string{}}
		var lat []float64
		for _, r := range results {
			if r.Model != m {
				continue
			}
			sm.Cases++
			if r.Passed {
				sm.Passed++
			} else if basePass[m][r.Case] {
				sm.Regressed = append(sm.Regressed, r.Case)
			}
			if r.Status != "succeeded" {
				sm.Errors++
			} else {
				lat = append(lat, r.LatencyMS)
			}
			if r.Version != "" && !slices.Contains(sm.Versions, r.Version) {
				sm.Versions = append(sm.Versions, r.Version)
			}
			sm.Tokens += r.Tokens
			sm.Cost += r.Cost
		}
		if sm.Cases > 0 {
			sm.PassRate = math.Round(float64(sm.Passed)/float64(sm.Cases)*1000) / 1000
		}
		sm.P50MS, sm.P95MS = math.Round(percentile(lat, 0.5)*10)/10, math.Round(percentile(lat, 0.95)*10)/10
		sm.Cost = math.Round(sm.Cost*1e6) / 1e6
		if br, ok := baseRate[m]; ok {
			b := math.Round(br*1000) / 1000
			sm.Baseline = &b
			sm.Regression = sm.PassRate < b || len(sm.Regressed) > 0
		}
		out = append(out, sm)
	}
	return out
}

func (s *Service) finish(ctx context.Context, tenantID, id string, results, baseline []CaseResult, failure string) error {
	return s.DB.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var models []string
		var cellID string
		if err := tx.QueryRow(ctx, `SELECT models, cell_id FROM ai_eval_runs WHERE id=$1`, id).Scan(&models, &cellID); err != nil {
			return err
		}
		if results == nil {
			results = []CaseResult{}
		}
		sum := Summarize(results, baseline, models)
		status := "completed"
		if failure != "" {
			status = "failed"
		}
		if _, err := tx.Exec(ctx, `UPDATE ai_eval_runs SET status=$2, results=$3, summary=$4, error=NULLIF($5,''), finished_at=now() WHERE id=$1`, id, status, results, sum, failure); err != nil {
			return err
		}
		regressed := []string{}
		for _, m := range sum {
			if m.Regression {
				regressed = append(regressed, m.Model)
			}
		}
		_, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: "system", ActorKind: "system", Action: "ai.eval.finished", Target: "ai_eval_run:" + id,
			Outcome: map[bool]string{true: "success", false: "failure"}[failure == ""], Payload: map[string]any{"status": status, "regressed_models": regressed}})
		return err
	})
}
