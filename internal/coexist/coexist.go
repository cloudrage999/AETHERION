// Package coexist runs source and target databases in parallel during a migration
// (CAP-MIG-018): the target follows the source by replication while both serve, so the move
// can be watched, cut over late, or rolled back. Coexistence starts only when an assessment
// finds it technically safe (keys for every table, matching columns, an empty target, the
// right server settings and privileges). Cutover is a separate decision by someone other than
// the requester; it waits until the target confirmed the source's current position and row
// counts match, carries sequences over and removes the replication. Rollback removes the
// replication and leaves the source untouched.
package coexist

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/change"
	"github.com/aetherion/aetherion/internal/discovery"
	"github.com/aetherion/aetherion/internal/evidence"
	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/providers"
	"github.com/aetherion/aetherion/internal/workflow"
	"github.com/aetherion/aetherion/pkg/provider"
)

// Error is a typed failure with an HTTP-like status.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func bad(f string, a ...any) error      { return &Error{400, fmt.Sprintf(f, a...)} }
func conflict(f string, a ...any) error { return &Error{409, fmt.Sprintf(f, a...)} }

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)

// Service runs coexistences.
type Service struct {
	Engine    *workflow.Engine
	Registry  *providers.Registry
	Discovery *discovery.Service
	Evidence  *evidence.Service
}

// Input creates a coexistence.
type Input struct {
	Name               string   `json:"name"`
	SourceConnectionID string   `json:"source_connection_id"`
	TargetConnectionID string   `json:"target_connection_id"`
	SourceDatabase     string   `json:"source_database"`
	TargetDatabase     string   `json:"target_database"`
	Tables             []string `json:"tables"`
	SourceAddress      string   `json:"source_address,omitempty"`
	Start              bool     `json:"start"` // start as soon as the assessment is safe
}

// Coexistence is one source/target pair running in parallel.
type Coexistence struct {
	ID                 string                      `json:"id"`
	Name               string                      `json:"name"`
	SourceConnectionID string                      `json:"source_connection_id"`
	TargetConnectionID string                      `json:"target_connection_id"`
	Request            provider.CoexistRequest     `json:"request"`
	AutoStart          bool                        `json:"start"`
	Status             string                      `json:"status"`
	Assessment         *provider.CoexistAssessment `json:"assessment,omitempty"`
	Replication        *provider.CoexistStatus     `json:"replication,omitempty"`
	ReplicationAt      *time.Time                  `json:"replication_at,omitempty"`
	RequestedBy        string                      `json:"requested_by"`
	CutoverBy          *string                     `json:"cutover_by,omitempty"`
	Note               *string                     `json:"note,omitempty"`
	LastError          *string                     `json:"last_error,omitempty"`
	EvidenceID         *string                     `json:"evidence_id,omitempty"`
	CreatedAt          time.Time                   `json:"created_at"`
	FinishedAt         *time.Time                  `json:"finished_at,omitempty"`
}

const cols = `id::text,name,source_connection_id::text,target_connection_id::text,request,auto_start,status,assessment,replication,replication_at,
	requested_by,cutover_by,note,last_error,evidence_id::text,created_at,finished_at`

func scan(r pgx.Row) (*Coexistence, error) {
	var x Coexistence
	err := r.Scan(&x.ID, &x.Name, &x.SourceConnectionID, &x.TargetConnectionID, &x.Request, &x.AutoStart, &x.Status, &x.Assessment, &x.Replication,
		&x.ReplicationAt, &x.RequestedBy, &x.CutoverBy, &x.Note, &x.LastError, &x.EvidenceID, &x.CreatedAt, &x.FinishedAt)
	return &x, err
}

// Get reads one coexistence.
func (s *Service) Get(ctx context.Context, tx pgx.Tx, id string) (*Coexistence, error) {
	if !ids.Valid(id) {
		return nil, &Error{404, "coexistence not found"}
	}
	x, err := scan(tx.QueryRow(ctx, `SELECT `+cols+` FROM migration_coexistence WHERE id=$1`, id))
	return x, db.NotFound(err)
}

// List lists coexistences, newest first.
func (s *Service) List(ctx context.Context, tx pgx.Tx, before string) ([]Coexistence, error) {
	rows, err := tx.Query(ctx, `SELECT `+cols+` FROM migration_coexistence WHERE ($1='' OR (created_at,id) < (SELECT created_at,id FROM migration_coexistence WHERE id=nullif($1,'')::uuid)) ORDER BY created_at DESC, id DESC LIMIT 200`, before)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Coexistence{}
	for rows.Next() {
		x, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *x)
	}
	return out, rows.Err()
}

// Create validates the input and queues the assessment.
func (s *Service) Create(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, corrID string, in Input) (*Coexistence, error) {
	if !nameRe.MatchString(in.Name) {
		return nil, bad("name must be 2-63 lowercase letters, digits or dashes")
	}
	if len(in.Tables) == 0 || len(in.Tables) > 100 {
		return nil, bad("tables must list 1 to 100 schema.table names")
	}
	src, err := s.Discovery.Get(ctx, tx, in.SourceConnectionID)
	if err != nil {
		return nil, bad("source connection not found")
	}
	dst, err := s.Discovery.Get(ctx, tx, in.TargetConnectionID)
	if err != nil {
		return nil, bad("target connection not found")
	}
	if src.Provider != dst.Provider {
		return nil, bad("source (%s) and target (%s) must use the same provider for replication", src.Provider, dst.Provider)
	}
	p, ok := s.Registry.Get(src.Provider)
	if !ok {
		return nil, bad("provider %s is not installed", src.Provider)
	}
	if _, ok := p.(provider.Coexister); !ok {
		return nil, bad("provider %s cannot keep databases in step", src.Provider)
	}
	id := ids.New()
	req := provider.CoexistRequest{ID: id, SourceDatabase: in.SourceDatabase, TargetDatabase: in.TargetDatabase, Tables: in.Tables, SourceAddress: in.SourceAddress}
	if src.ID == dst.ID && req.SourceDatabase == req.TargetDatabase {
		return nil, bad("source and target are the same database")
	}
	if _, err := tx.Exec(ctx, `INSERT INTO migration_coexistence (id,tenant_id,cell_id,name,source_connection_id,target_connection_id,request,auto_start,requested_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`, id, tenantID, cellID, in.Name, src.ID, dst.ID, req, in.Start, actor); err != nil {
		if db.IsUniqueViolation(err) {
			return nil, conflict("a coexistence named %s exists", in.Name)
		}
		return nil, err
	}
	if err := s.enqueue(ctx, tx, tenantID, cellID, id, "assess", corrID, actor); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "migration.coexistence_created", Target: "coexistence:" + id,
		Outcome: "success", Payload: map[string]any{"source": src.ID, "target": dst.ID, "tables": in.Tables}}); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

func (s *Service) enqueue(ctx context.Context, tx pgx.Tx, tenantID, cellID, id, action, corrID, actor string) error {
	x, err := s.Get(ctx, tx, id)
	if err != nil {
		return err
	}
	src, err := s.Discovery.Get(ctx, tx, x.SourceConnectionID)
	if err != nil {
		return err
	}
	dst, err := s.Discovery.Get(ctx, tx, x.TargetConnectionID)
	if err != nil {
		return err
	}
	runID, err := s.Engine.StartRun(ctx, tx, tenantID, cellID, "migration.coexist", "coexistence:"+id+":"+action, corrID, actor)
	if err != nil {
		return err
	}
	_, err = s.Engine.Enqueue(ctx, tx, workflow.Spec{TenantID: tenantID, CellID: cellID, RunID: runID, Pool: jobs.PoolMigration, Kind: jobs.KindCoexist,
		Key: "coexistence:" + id + ":" + action + ":" + ids.New(), Input: jobs.CoexistInput{CoexistenceID: id, Action: action, Source: src.Ref(), Target: dst.Ref(), Request: x.Request},
		MaxAttempts: map[bool]int{true: 1, false: 3}[action == "cutover" || action == "start"]})
	return err
}

var transitions = map[string]struct {
	from []string
	via  string
}{
	"start":    {[]string{"assessed"}, "starting"},
	"status":   {[]string{"replicating"}, "replicating"},
	"cutover":  {[]string{"replicating"}, "cutting_over"},
	"rollback": {[]string{"replicating", "starting", "failed"}, "rolling_back"},
	"assess":   {[]string{"unsafe", "assessed"}, "assessing"},
}

// Act runs an action: start, status (refresh), cutover or rollback. Cutover needs someone
// other than the requester (the caller checks the approve permission); during a change freeze of
// production, or outside its maintenance windows, it needs an admin or owner (roles are the caller's).
func (s *Service) Act(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, roles []string, corrID, id, action, note string) (*Coexistence, error) {
	t, ok := transitions[action]
	if !ok {
		return nil, bad("unknown action %s", action)
	}
	if _, err := tx.Exec(ctx, `SELECT 1 FROM migration_coexistence WHERE id=$1 FOR UPDATE`, id); err != nil {
		return nil, err
	}
	x, err := s.Get(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	allowed := false
	for _, f := range t.from {
		allowed = allowed || f == x.Status
	}
	if !allowed {
		return nil, conflict("cannot %s a coexistence that is %s", action, x.Status)
	}
	if action == "cutover" {
		if actor == x.RequestedBy {
			return nil, &Error{403, "the cutover is decided by someone other than the requester"}
		}
		if x.Replication == nil || !x.Replication.InSync {
			return nil, conflict("the last replication status is not in sync: refresh it first")
		}
		if len(note) < 3 {
			return nil, bad("a note is required for the cutover decision")
		}
		if _, err := change.PassHolds(ctx, tx, tenantID, "production", roles, note); err != nil {
			var f *change.ErrForbidden
			if errors.As(err, &f) {
				return nil, &Error{403, f.Msg}
			}
			return nil, err
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE migration_coexistence SET status=$2, note=COALESCE(NULLIF($3,''), note), cutover_by=CASE WHEN $4 THEN $5 ELSE cutover_by END WHERE id=$1`,
		id, t.via, note, action == "cutover", actor); err != nil {
		return nil, err
	}
	if err := s.enqueue(ctx, tx, tenantID, cellID, id, action, corrID, actor); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "migration.coexistence_" + action, Target: "coexistence:" + id,
		Outcome: "success", Payload: map[string]any{"note": note}}); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

// Register installs the job handlers.
func (s *Service) Register() {
	s.Engine.Register(jobs.KindCoexist, workflow.Handler{OnSuccess: s.onDone, OnFailure: s.onFailed})
}

func (s *Service) onFailed(ctx context.Context, tx pgx.Tx, job *workflow.Job, class, msg string) error {
	var in jobs.CoexistInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return err
	}
	// A failed refresh or cutover leaves replication running; a failed start or rollback
	// needs attention (rollback can be retried from failed).
	next := map[string]string{"assess": "failed", "start": "failed", "status": "replicating", "cutover": "replicating", "rollback": "failed"}[in.Action]
	_, err := tx.Exec(ctx, `UPDATE migration_coexistence SET status=$2, last_error=$3 WHERE id=$1`, in.CoexistenceID, next, in.Action+": "+class+": "+msg)
	return err
}

func (s *Service) onDone(ctx context.Context, tx pgx.Tx, job *workflow.Job, result json.RawMessage) error {
	var in jobs.CoexistInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return err
	}
	var out jobs.CoexistResult
	if err := json.Unmarshal(result, &out); err != nil {
		return err
	}
	id := in.CoexistenceID
	switch in.Action {
	case "assess":
		st := "unsafe"
		if out.Assessment != nil && out.Assessment.Safe {
			st = "assessed"
		}
		if _, err := tx.Exec(ctx, `UPDATE migration_coexistence SET status=$2, assessment=$3, last_error=NULL WHERE id=$1`, id, st, out.Assessment); err != nil {
			return err
		}
		x, err := s.Get(ctx, tx, id)
		if err != nil {
			return err
		}
		if st == "assessed" && x.AutoStart {
			if _, err := tx.Exec(ctx, `UPDATE migration_coexistence SET status='starting' WHERE id=$1`, id); err != nil {
				return err
			}
			return s.enqueue(ctx, tx, job.TenantID, job.CellID, id, "start", "coexistence:"+id, x.RequestedBy)
		}
		return nil
	case "start", "status":
		_, err := tx.Exec(ctx, `UPDATE migration_coexistence SET status='replicating', replication=$2, replication_at=now(), last_error=NULL WHERE id=$1`, id, out.Status)
		return err
	case "cutover", "rollback":
		st := map[string]string{"cutover": "cut_over", "rollback": "rolled_back"}[in.Action]
		if _, err := tx.Exec(ctx, `UPDATE migration_coexistence SET status=$2, replication=$3, replication_at=now(), last_error=NULL, finished_at=now() WHERE id=$1`, id, st, out.Status); err != nil {
			return err
		}
		x, err := s.Get(ctx, tx, id)
		if err != nil {
			return err
		}
		b := &evidence.Bundle{Subject: "coexistence:" + id, Kind: "coexistence", CreatedAt: time.Now().UTC(),
			Summary: map[string]any{"outcome": st, "requested_by": x.RequestedBy, "cutover_by": x.CutoverBy, "note": x.Note, "tables": x.Request.Tables}}
		for k, v := range map[string]any{"assessment": x.Assessment, "final_status": out.Status} {
			it, err := evidence.NewItem(k, v)
			if err != nil {
				return err
			}
			b.Items = append(b.Items, it)
		}
		rec, err := s.Evidence.Save(ctx, tx, job.TenantID, job.CellID, b)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE migration_coexistence SET evidence_id=$2 WHERE id=$1`, id, rec.ID); err != nil {
			return err
		}
		_, err = audit.Append(ctx, tx, job.TenantID, job.CellID, audit.Entry{Actor: "system", ActorKind: "system", Action: "migration.coexistence_" + st, Target: "coexistence:" + id,
			Outcome: "success", Payload: map[string]any{"evidence_id": rec.ID}})
		return err
	}
	return nil
}
