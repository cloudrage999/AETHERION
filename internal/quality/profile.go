package quality

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/evidence"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/pkg/profile"
)

// ---- CPU profiles from Linux perf and folded stacks (CAP-INT-076) ----

// ProfileRecord is one stored CPU profile.
type ProfileRecord struct {
	ID         string           `json:"id"`
	Repo       string           `json:"repo"`
	Commit     string           `json:"commit"`
	Name       string           `json:"name"`
	Format     string           `json:"format"`
	Event      string           `json:"event,omitempty"`
	Samples    int64            `json:"samples"`
	Top        []profile.Func   `json:"top_functions"`
	Stacks     []profile.Stack  `json:"stacks,omitempty"`
	Truncated  bool             `json:"stacks_truncated"`
	BaselineID *string          `json:"baseline_id,omitempty"`
	Changes    []profile.Change `json:"changes"`
	EvidenceID *string          `json:"evidence_id,omitempty"`
	CreatedBy  string           `json:"created_by"`
	CreatedAt  time.Time        `json:"created_at"`
}

// profileShift is the self-share change, in percentage points, reported against the baseline.
const profileShift = 5

// UploadProfile parses a profile, compares it with the previous profile of the same name in
// the repository (another commit), and stores the summary with the raw upload as evidence.
func (s *Service) UploadProfile(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, t Target, name, format string, raw []byte) (*ProfileRecord, error) {
	if err := s.resolve(ctx, tx, &t); err != nil {
		return nil, err
	}
	if !loadNameRe.MatchString(name) {
		return nil, bad("name must be 1-100 lowercase letters, digits, dots, dashes or underscores")
	}
	if len(raw) > MaxReportBytes {
		return nil, bad("profile is larger than %d bytes", MaxReportBytes)
	}
	p, err := profile.Parse(format, raw)
	if err != nil {
		return nil, bad("%s", err.Error())
	}
	sum := p.Summarize(2000)
	rec := &ProfileRecord{ID: ids.New(), Repo: t.Repo, Commit: t.Commit, Name: name, Format: sum.Format, Event: sum.Event, Samples: sum.Samples,
		Top: sum.Functions, Stacks: sum.Stacks, Truncated: sum.Truncated, Changes: []profile.Change{}, CreatedBy: actor, CreatedAt: s.now()}
	var bid string
	var base profile.Summary
	err = tx.QueryRow(ctx, `SELECT id::text, summary FROM cq_profiles WHERE repo=$1 AND name=$2 AND commit_sha<>$3 ORDER BY created_at DESC LIMIT 1`, t.Repo, name, t.Commit).Scan(&bid, &base)
	switch {
	case err == nil:
		rec.BaselineID = &bid
		rec.Changes = profile.Compare(base, sum, profileShift)
		if rec.Changes == nil {
			rec.Changes = []profile.Change{}
		}
	case err != pgx.ErrNoRows:
		return nil, err
	}
	item, err := evidence.NewItem("profile-"+sum.Format, string(raw))
	if err != nil {
		return nil, err
	}
	ev, err := s.Evidence.Save(ctx, tx, tenantID, cellID, &evidence.Bundle{Subject: "repo:" + t.Repo + "@" + t.Commit, Kind: "cpu_profile", CreatedAt: s.now(),
		Items: []evidence.BundleItem{item}, Summary: map[string]any{"name": name, "samples": sum.Samples, "event": sum.Event, "top": topName(sum)}})
	if err != nil {
		return nil, err
	}
	rec.EvidenceID = &ev.ID
	if _, err := tx.Exec(ctx, `INSERT INTO cq_profiles (id, tenant_id, cell_id, repo, commit_sha, run_id, name, format, event, samples, summary, baseline_id, changes, evidence_id, created_by, created_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)`, rec.ID, tenantID, cellID, rec.Repo, rec.Commit, nullable(t.RunID), name, rec.Format, rec.Event, rec.Samples,
		sum, rec.BaselineID, rec.Changes, ev.ID, actor, rec.CreatedAt); err != nil {
		return nil, err
	}
	return rec, s.audit(ctx, tx, tenantID, cellID, actor, "quality.profile_uploaded", "repo:"+t.Repo, map[string]any{"commit": t.Commit, "name": name, "samples": rec.Samples, "shifts": len(rec.Changes)})
}

func topName(s profile.Summary) string {
	if len(s.Functions) == 0 {
		return ""
	}
	return s.Functions[0].Name
}

const profileCols = `id::text, repo, commit_sha, name, format, event, samples, summary, baseline_id::text, changes, evidence_id::text, created_by, created_at`

func scanProfile(r pgx.Row, stacks bool) (*ProfileRecord, error) {
	var x ProfileRecord
	var sum profile.Summary
	if err := r.Scan(&x.ID, &x.Repo, &x.Commit, &x.Name, &x.Format, &x.Event, &x.Samples, &sum, &x.BaselineID, &x.Changes, &x.EvidenceID, &x.CreatedBy, &x.CreatedAt); err != nil {
		return nil, err
	}
	x.Top, x.Truncated = sum.Functions, sum.Truncated
	if len(x.Top) > 10 && !stacks {
		x.Top = x.Top[:10]
	}
	if stacks {
		x.Stacks = sum.Stacks
	}
	return &x, nil
}

// GetProfile returns a profile with its stacks (for a flame graph).
func (s *Service) GetProfile(ctx context.Context, tx pgx.Tx, id string) (*ProfileRecord, error) {
	if !ids.Valid(id) {
		return nil, &Error{404, "not found"}
	}
	p, err := scanProfile(tx.QueryRow(ctx, `SELECT `+profileCols+` FROM cq_profiles WHERE id=$1`, id), true)
	if err != nil {
		return nil, db.NotFound(err)
	}
	return p, nil
}

// Profiles lists a repository's profiles, newest first, with their ten hottest functions.
func (s *Service) Profiles(ctx context.Context, tx pgx.Tx, repo, name string, before string, limit int) ([]ProfileRecord, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	rows, err := tx.Query(ctx, `SELECT `+profileCols+` FROM cq_profiles WHERE repo=$1 AND ($2='' OR name=$2) AND ($4='' OR (created_at,id) < (SELECT created_at,id FROM cq_profiles WHERE id=nullif($4,'')::uuid)) ORDER BY created_at DESC, id DESC LIMIT $3`, repo, name, limit, before)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (ProfileRecord, error) {
		x, err := scanProfile(r, false)
		if err != nil {
			return ProfileRecord{}, err
		}
		return *x, nil
	})
	if out == nil {
		out = []ProfileRecord{}
	}
	return out, err
}
