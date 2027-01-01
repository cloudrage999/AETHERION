package quality

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/evidence"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/pkg/contract"
)

// ---- API contract testing (CAP-CQS-014) ----

// Contract is one stored API contract and its comparison with the previous version.
type Contract struct {
	ID          string           `json:"id"`
	Repo        string           `json:"repo"`
	Commit      string           `json:"commit"`
	Name        string           `json:"name"`
	Format      string           `json:"format"`
	Title       string           `json:"title"`
	Version     string           `json:"version"`
	Operations  int              `json:"operations"`
	BaselineID  *string          `json:"baseline_id,omitempty"`
	Compatible  bool             `json:"compatible"`
	Breaking    int              `json:"breaking_count"`
	NonBreaking int              `json:"nonbreaking_count"`
	Report      *contract.Report `json:"report,omitempty"`
	EvidenceID  *string          `json:"evidence_id,omitempty"`
	CreatedBy   string           `json:"created_by"`
	CreatedAt   time.Time        `json:"created_at"`
}

// UploadContract stores an OpenAPI 3 or Swagger 2.0 document (JSON or YAML) and compares it with
// the latest contract of the same name from another commit of the repository. The first contract
// of a name has no baseline and is compatible by definition.
func (s *Service) UploadContract(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, t Target, name string, raw []byte) (*Contract, error) {
	if err := s.resolve(ctx, tx, &t); err != nil {
		return nil, err
	}
	if !loadNameRe.MatchString(name) {
		return nil, bad("name must be 1-100 lowercase letters, digits, dots, dashes or underscores")
	}
	if len(raw) > MaxReportBytes {
		return nil, bad("contract is larger than %d bytes", MaxReportBytes)
	}
	spec, err := contract.Parse(raw)
	if err != nil {
		return nil, bad("%s", err.Error())
	}
	c := &Contract{ID: ids.New(), Repo: t.Repo, Commit: t.Commit, Name: name, Format: spec.Format, Title: spec.Title, Version: spec.Version,
		Operations: len(spec.Operations), Compatible: true, CreatedBy: actor, CreatedAt: s.now()}
	var bid string
	var braw []byte
	err = tx.QueryRow(ctx, `SELECT id::text, spec FROM cq_contracts WHERE repo=$1 AND name=$2 AND commit_sha<>$3 ORDER BY created_at DESC LIMIT 1`, t.Repo, name, t.Commit).Scan(&bid, &braw)
	switch {
	case err == nil:
		base, perr := contract.Parse(braw)
		if perr != nil {
			return nil, fmt.Errorf("stored baseline contract %s: %w", bid, perr)
		}
		c.BaselineID = &bid
		c.Report = contract.Diff(base, spec)
		c.Compatible, c.Breaking, c.NonBreaking = c.Report.Compatible, len(c.Report.Breaking), len(c.Report.NonBreaking)
	case err != pgx.ErrNoRows:
		return nil, err
	}
	items := []evidence.BundleItem{}
	item, err := evidence.NewItem("contract", string(raw))
	if err != nil {
		return nil, err
	}
	items = append(items, item)
	if c.Report != nil {
		rb, _ := json.Marshal(c.Report)
		ri, err := evidence.NewItem("contract-diff", string(rb))
		if err != nil {
			return nil, err
		}
		items = append(items, ri)
	}
	rec, err := s.Evidence.Save(ctx, tx, tenantID, cellID, &evidence.Bundle{Subject: "repo:" + t.Repo + "@" + t.Commit, Kind: "api_contract", CreatedAt: s.now(), Items: items,
		Summary: map[string]any{"name": name, "format": c.Format, "operations": c.Operations, "baseline_id": c.BaselineID, "compatible": c.Compatible, "breaking": c.Breaking}})
	if err != nil {
		return nil, err
	}
	c.EvidenceID = &rec.ID
	var report any
	if c.Report != nil {
		report = c.Report
	}
	if _, err := tx.Exec(ctx, `INSERT INTO cq_contracts (id, tenant_id, cell_id, repo, commit_sha, run_id, name, format, title, version, operations, spec, baseline_id, compatible, breaking_count, nonbreaking_count, report, evidence_id, created_by, created_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)`,
		c.ID, tenantID, cellID, c.Repo, c.Commit, nullable(t.RunID), name, c.Format, c.Title, c.Version, c.Operations, raw, c.BaselineID, c.Compatible, c.Breaking, c.NonBreaking,
		report, rec.ID, actor, c.CreatedAt); err != nil {
		return nil, err
	}
	return c, s.audit(ctx, tx, tenantID, cellID, actor, "quality.contract_uploaded", "repo:"+t.Repo, map[string]any{"commit": t.Commit, "name": name, "compatible": c.Compatible, "breaking": c.Breaking})
}

// Contracts lists a repository's contract history, newest first, without the diff reports.
func (s *Service) Contracts(ctx context.Context, tx pgx.Tx, repo, name string, before string, limit int) ([]Contract, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	rows, err := tx.Query(ctx, `SELECT id::text, repo, commit_sha, name, format, title, version, operations, baseline_id::text, compatible, breaking_count, nonbreaking_count, evidence_id::text, created_by, created_at
		FROM cq_contracts WHERE repo=$1 AND ($2='' OR name=$2) AND ($4='' OR (created_at,id) < (SELECT created_at,id FROM cq_contracts WHERE id=nullif($4,'')::uuid)) ORDER BY created_at DESC, id DESC LIMIT $3`, repo, name, limit, before)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Contract, error) {
		var x Contract
		return x, r.Scan(&x.ID, &x.Repo, &x.Commit, &x.Name, &x.Format, &x.Title, &x.Version, &x.Operations, &x.BaselineID, &x.Compatible, &x.Breaking, &x.NonBreaking, &x.EvidenceID, &x.CreatedBy, &x.CreatedAt)
	})
	if out == nil {
		out = []Contract{}
	}
	return out, err
}

// GetContract returns one contract with its diff report.
func (s *Service) GetContract(ctx context.Context, tx pgx.Tx, id string) (*Contract, error) {
	if !ids.Valid(id) {
		return nil, &Error{404, "contract not found"}
	}
	var x Contract
	var rep []byte
	err := tx.QueryRow(ctx, `SELECT id::text, repo, commit_sha, name, format, title, version, operations, baseline_id::text, compatible, breaking_count, nonbreaking_count, report, evidence_id::text, created_by, created_at
		FROM cq_contracts WHERE id=$1`, id).Scan(&x.ID, &x.Repo, &x.Commit, &x.Name, &x.Format, &x.Title, &x.Version, &x.Operations, &x.BaselineID, &x.Compatible, &x.Breaking, &x.NonBreaking, &rep, &x.EvidenceID, &x.CreatedBy, &x.CreatedAt)
	if err == pgx.ErrNoRows {
		return nil, &Error{404, "contract not found"}
	}
	if err != nil {
		return nil, err
	}
	if len(rep) > 0 {
		x.Report = &contract.Report{}
		if err := json.Unmarshal(rep, x.Report); err != nil {
			return nil, err
		}
	}
	return &x, nil
}

// contractChecks adds the gate's contract condition for a commit: the latest contract of every
// name uploaded for the commit must be compatible with its baseline.
func (s *Service) contractChecks(ctx context.Context, tx pgx.Tx, g *Gate, t Target, add func(string, bool, string)) error {
	if !g.RequireCompatibleContracts {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT DISTINCT ON (name) name, compatible, breaking_count FROM cq_contracts WHERE repo=$1 AND commit_sha LIKE $2||'%' ORDER BY name, created_at DESC`, t.Repo, t.Commit)
	if err != nil {
		return err
	}
	type latest struct {
		name     string
		ok       bool
		breaking int
	}
	ls, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (latest, error) {
		var x latest
		return x, r.Scan(&x.name, &x.ok, &x.breaking)
	})
	if err != nil {
		return err
	}
	if len(ls) == 0 {
		add("api_contracts", false, "no API contract uploaded for this commit")
		return nil
	}
	bad, changes := 0, 0
	for _, l := range ls {
		if !l.ok {
			bad++
			changes += l.breaking
		}
	}
	add("api_contracts", bad == 0, fmt.Sprintf("%d contract(s), %d with %d breaking change(s)", len(ls), bad, changes))
	return nil
}
