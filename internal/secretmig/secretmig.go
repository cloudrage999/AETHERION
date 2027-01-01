// Package secretmig migrates connection credentials to another secret store by re-issuing them,
// never by copying (CAP-MIG-030). For each connection the control plane generates a new random
// credential, writes it only to the target store (a new entry, never overwriting one), and a
// worker sets it at the issuer using the current credential, proves a fresh login with it and
// checks the old one is refused. Only then does the connection point at the new reference. The
// old secret value is never read for export, returned, logged or written anywhere; connections
// whose provider cannot re-issue are reported for manual re-issue at the source.
package secretmig

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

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

// Error is a typed failure with an HTTP status.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func bad(f string, a ...any) error { return &Error{400, fmt.Sprintf(f, a...)} }

// Service wires secret migrations.
type Service struct {
	DB        *db.DB
	Engine    *workflow.Engine
	Discovery *discovery.Service
	Registry  *providers.Registry
	Secrets   *secrets.Service
}

// Register installs the job handlers.
func (s *Service) Register() {
	s.Engine.Register(jobs.KindSecretReissue, workflow.Handler{OnSuccess: s.onSuccess, OnFailure: s.onFailure})
}

// Input asks for a migration.
type Input struct {
	Name          string   `json:"name"`
	ConnectionIDs []string `json:"connection_ids"`
	Target        string   `json:"target"`      // vault | local
	TargetPath    string   `json:"target_path"` // vault: <mount>/<path prefix>; local: name prefix
}

// Item is one connection in a migration.
type Item struct {
	ID           string          `json:"id"`
	ConnectionID string          `json:"connection_id"`
	Connection   string          `json:"connection"`
	Provider     string          `json:"provider"`
	Status       string          `json:"status"` // pending | manual | reissuing | reissued | failed
	SourceRef    string          `json:"source_ref"`
	TargetRef    *string         `json:"target_ref,omitempty"`
	Result       json.RawMessage `json:"result,omitempty"`
	Detail       *string         `json:"detail,omitempty"`
	UpdatedAt    time.Time       `json:"updated_at"`
}

// Migration groups items.
type Migration struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Target      string    `json:"target"`
	TargetPath  string    `json:"target_path"`
	Status      string    `json:"status"` // planned | running | completed | completed_with_manual | failed
	Items       []Item    `json:"items"`
	RequestedBy string    `json:"requested_by"`
	CreatedAt   time.Time `json:"created_at"`
}

var (
	vaultPathRe = regexp.MustCompile(`^[A-Za-z0-9_-]+(/[A-Za-z0-9_.-]+)+$`)
	localPfxRe  = regexp.MustCompile(`^[a-z][a-z0-9-]{0,40}$`)
)

// Create plans a migration: re-issuable connections become pending, others manual.
func (s *Service) Create(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in Input) (*Migration, error) {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		return nil, bad("name is required")
	}
	switch in.Target {
	case "vault":
		if !vaultPathRe.MatchString(in.TargetPath) || strings.Contains(in.TargetPath, "..") {
			return nil, bad("target_path must be <mount>/<path>, for example secret/aetherion/connections")
		}
		if s.Secrets.Vault == nil {
			return nil, bad("the vault target needs AETHER_OPENBAO_ADDR and AETHER_OPENBAO_TOKEN on the control plane")
		}
	case "local":
		if !localPfxRe.MatchString(in.TargetPath) {
			return nil, bad("target_path must be a lower-case name prefix")
		}
	default:
		return nil, bad("target must be vault or local")
	}
	if len(in.ConnectionIDs) == 0 || len(in.ConnectionIDs) > 100 {
		return nil, bad("give 1 to 100 connection_ids")
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO secret_migrations(id,tenant_id,cell_id,name,target,target_path,status,requested_by) VALUES ($1,$2,$3,$4,$5,$6,'planned',$7)`,
		id, tenantID, cellID, in.Name, in.Target, in.TargetPath, actor); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, cid := range in.ConnectionIDs {
		if seen[cid] {
			return nil, bad("connection %s is listed twice", cid)
		}
		seen[cid] = true
		c, err := s.Discovery.Get(ctx, tx, cid)
		if err != nil {
			return nil, bad("connection %s not found", cid)
		}
		if c.SecretRef == "" {
			return nil, bad("connection %s has no credential", c.Name)
		}
		status, detail := "pending", ""
		p, ok := s.Registry.Get(c.Provider)
		if _, can := p.(provider.CredentialReissuer); !ok || !can {
			status, detail = "manual", "the "+c.Provider+" provider cannot re-issue credentials: create a new credential at the source, store it in the target and update the connection; never copy the old value"
		}
		if _, err := tx.Exec(ctx, `INSERT INTO secret_migration_items(id,tenant_id,cell_id,migration_id,connection_id,status,source_ref,detail) VALUES ($1,$2,$3,$4,$5,$6,$7,NULLIF($8,''))`,
			ids.New(), tenantID, cellID, id, cid, status, c.SecretRef, detail); err != nil {
			return nil, err
		}
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "secret_migration.planned", Target: "secret_migration:" + id, Outcome: "success",
		Payload: map[string]any{"target": in.Target, "target_path": in.TargetPath, "connections": len(in.ConnectionIDs)}}); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

func newCredential() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// Run stages a new credential in the target for every pending item and queues its re-issue.
func (s *Service) Run(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string) (*Migration, error) {
	m, err := s.Get(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if m.Status != "planned" {
		return nil, &Error{409, "the migration is " + m.Status}
	}
	runID, err := s.Engine.StartRun(ctx, tx, tenantID, cellID, "secret_migration", "secret_migration:"+id, id, actor)
	if err != nil {
		return nil, err
	}
	for _, it := range m.Items {
		if it.Status != "pending" {
			continue
		}
		c, err := s.Discovery.Get(ctx, tx, it.ConnectionID)
		if err != nil {
			return nil, err
		}
		value := newCredential()
		var ref string
		switch m.Target {
		case "vault":
			rest := m.TargetPath + "/" + c.Name + "-" + it.ID[:8] + "#password"
			if err := s.Secrets.Vault.Create(ctx, rest, value); err != nil {
				return nil, &Error{502, "staging in the target failed: " + err.Error()}
			}
			ref = "vault:" + rest
		case "local":
			name := m.TargetPath + "-" + strings.ToLower(it.ID[len(it.ID)-12:])
			if ref, err = s.Secrets.Put(ctx, tx, tenantID, cellID, name, value); err != nil {
				return nil, err
			}
		}
		value = ""
		if _, err := tx.Exec(ctx, `UPDATE secret_migration_items SET status='reissuing', target_ref=$2, updated_at=now() WHERE id=$1`, it.ID, ref); err != nil {
			return nil, err
		}
		if _, err := s.Engine.Enqueue(ctx, tx, workflow.Spec{TenantID: tenantID, CellID: cellID, RunID: runID, Pool: jobs.PoolChanges, Kind: jobs.KindSecretReissue,
			Key: "secret-reissue:" + it.ID, MaxAttempts: 1, Input: jobs.SecretReissueInput{ItemID: it.ID, Connection: c.Ref()}}); err != nil {
			return nil, err
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE secret_migrations SET status='running', run_id=$2 WHERE id=$1`, id, runID); err != nil {
		return nil, err
	}
	if err := s.settle(ctx, tx, id); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "secret_migration.started", Target: "secret_migration:" + id, Outcome: "success"}); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

// StagedRef returns the staged target reference of the item a re-issue job works on; the broker
// resolves it for that job only.
func (s *Service) StagedRef(ctx context.Context, tenantID, jobID string, input json.RawMessage) (string, error) {
	var in jobs.SecretReissueInput
	if err := json.Unmarshal(input, &in); err != nil || !ids.Valid(in.ItemID) {
		return "", errors.New("job has no re-issue item")
	}
	var ref string
	err := s.DB.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT i.target_ref FROM secret_migration_items i JOIN jobs j ON j.id=$2 AND j.input->>'item_id' = i.id::text
			WHERE i.id=$1 AND i.status='reissuing' AND i.connection_id::text = j.input->'connection'->>'id'`, in.ItemID, jobID).Scan(&ref)
	})
	return ref, err
}

func (s *Service) onSuccess(ctx context.Context, tx pgx.Tx, job *workflow.Job, raw json.RawMessage) error {
	var in jobs.SecretReissueInput
	_ = json.Unmarshal(job.Input, &in)
	var res provider.ReissueResult
	_ = json.Unmarshal(raw, &res)
	var migID, connID, target string
	if err := tx.QueryRow(ctx, `SELECT migration_id::text, connection_id::text, target_ref FROM secret_migration_items WHERE id=$1`, in.ItemID).Scan(&migID, &connID, &target); err != nil {
		return err
	}
	status, detail := "reissued", res.Detail
	if !res.Applied {
		status = "failed"
	} else {
		// The issuer now holds only the new credential: the connection must follow it, verified or not.
		if _, err := tx.Exec(ctx, `UPDATE connections SET secret_ref=$2 WHERE id=$1`, connID, target); err != nil {
			return err
		}
		if !res.NewVerified {
			status = "failed"
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE secret_migration_items SET status=$2, result=$3, detail=NULLIF($4,''), updated_at=now() WHERE id=$1`, in.ItemID, status, raw, detail); err != nil {
		return err
	}
	if _, err := audit.Append(ctx, tx, job.TenantID, job.CellID, audit.Entry{Actor: "system:secret-migration", ActorKind: "system", Action: "secret_migration.reissued",
		Target: "connection:" + connID, Outcome: map[bool]string{true: "success", false: "failure"}[status == "reissued"],
		Payload: map[string]any{"migration_id": migID, "principal": res.Principal, "applied": res.Applied, "new_verified": res.NewVerified, "old_rejected": res.OldRejected, "target_ref": target}}); err != nil {
		return err
	}
	return s.settle(ctx, tx, migID)
}

func (s *Service) onFailure(ctx context.Context, tx pgx.Tx, job *workflow.Job, class, msg string) error {
	var in jobs.SecretReissueInput
	_ = json.Unmarshal(job.Input, &in)
	var migID string
	if err := tx.QueryRow(ctx, `UPDATE secret_migration_items SET status='failed', detail=$2, updated_at=now() WHERE id=$1 RETURNING migration_id::text`,
		in.ItemID, "re-issue failed before the issuer changed ("+class+"): "+msg+"; the connection keeps its current credential").Scan(&migID); err != nil {
		return err
	}
	return s.settle(ctx, tx, migID)
}

func (s *Service) settle(ctx context.Context, tx pgx.Tx, id string) error {
	var open, failed, manual int
	if err := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE status IN ('pending','reissuing')), count(*) FILTER (WHERE status='failed'), count(*) FILTER (WHERE status='manual')
		FROM secret_migration_items WHERE migration_id=$1`, id).Scan(&open, &failed, &manual); err != nil {
		return err
	}
	if open > 0 {
		return nil
	}
	st := "completed"
	switch {
	case failed > 0:
		st = "failed"
	case manual > 0:
		st = "completed_with_manual"
	}
	_, err := tx.Exec(ctx, `UPDATE secret_migrations SET status=$2, finished_at=now() WHERE id=$1 AND status='running'`, id, st)
	return err
}

// Get returns a migration with its items.
func (s *Service) Get(ctx context.Context, tx pgx.Tx, id string) (*Migration, error) {
	if !ids.Valid(id) {
		return nil, &Error{404, "secret migration not found"}
	}
	m := &Migration{}
	err := tx.QueryRow(ctx, `SELECT id, name, target, target_path, status, requested_by, created_at FROM secret_migrations WHERE id=$1`, id).
		Scan(&m.ID, &m.Name, &m.Target, &m.TargetPath, &m.Status, &m.RequestedBy, &m.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, &Error{404, "secret migration not found"}
	}
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT i.id, i.connection_id::text, c.name, c.provider, i.status, i.source_ref, i.target_ref, i.result, i.detail, i.updated_at
		FROM secret_migration_items i JOIN connections c ON c.id=i.connection_id WHERE i.migration_id=$1 ORDER BY c.name`, id)
	if err != nil {
		return nil, err
	}
	m.Items, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Item, error) {
		var it Item
		var res []byte
		err := r.Scan(&it.ID, &it.ConnectionID, &it.Connection, &it.Provider, &it.Status, &it.SourceRef, &it.TargetRef, &res, &it.Detail, &it.UpdatedAt)
		it.Result = res
		return it, err
	})
	return m, err
}

// List returns migrations, newest first.
func (s *Service) List(ctx context.Context, tx pgx.Tx, before string) ([]Migration, error) {
	rows, err := tx.Query(ctx, `SELECT id FROM secret_migrations WHERE ($1='' OR (created_at,id) < (SELECT created_at,id FROM secret_migrations WHERE id=nullif($1,'')::uuid)) ORDER BY created_at DESC, id DESC LIMIT 100`, before)
	if err != nil {
		return nil, err
	}
	idl, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	out := []Migration{}
	for _, id := range idl {
		m, err := s.Get(ctx, tx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, *m)
	}
	return out, nil
}
