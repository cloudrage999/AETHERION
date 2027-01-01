package transfer

// Artifact repository migrations (CAP-MIG-026) move OCI repositories from one registry
// connection to another. A sync pass runs in a worker and copies every tag by content, so the
// target holds digest-identical manifests and blobs; passes can repeat while the source stays
// in use and copy only tags whose digest changed. A verification pass checks every tag's
// digest on both registries and every referenced blob on the target. Cutover needs a clean
// verification no older than the last sync and a second person's approval; the source
// registry is never modified.

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/change"
	"github.com/aetherion/aetherion/internal/discovery"
	"github.com/aetherion/aetherion/internal/events"
	"github.com/aetherion/aetherion/internal/evidence"
	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/workflow"
)

// RegistryMaxTags bounds one pass.
const RegistryMaxTags = 2000

var gitRepoRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}(/[A-Za-z0-9_.-]{1,100}){1,3}$`)

var registryRepoRe = regexp.MustCompile(`^[a-z0-9]+([._-][a-z0-9]+)*(/[a-z0-9]+([._-][a-z0-9]+)*){0,6}$`)

// RegistryInput creates an artifact repository migration.
type RegistryInput struct {
	Name               string   `json:"name"`
	SourceConnectionID string   `json:"source_connection_id"`
	TargetConnectionID string   `json:"target_connection_id"`
	Repositories       []string `json:"repositories"`  // empty: every repository in the source catalog
	TargetPrefix       string   `json:"target_prefix"` // optional namespace on the target (for git: the target owner)
	Kind               string   `json:"-"`             // oci or git, set by the route
}

// RegistryMigration is one artifact repository migration.
type RegistryMigration struct {
	ID                 string          `json:"id"`
	Kind               string          `json:"kind"` // oci | git
	Name               string          `json:"name"`
	SourceConnectionID string          `json:"source_connection_id"`
	TargetConnectionID string          `json:"target_connection_id"`
	Repositories       []string        `json:"repositories"`
	TargetPrefix       string          `json:"target_prefix"`
	Status             string          `json:"status"`
	Pass               int             `json:"pass"`
	SyncResult         json.RawMessage `json:"sync_result,omitempty"`
	Verification       json.RawMessage `json:"verification,omitempty"`
	VerifiedAt         *time.Time      `json:"verified_at,omitempty"`
	CutoverRequestedBy *string         `json:"cutover_requested_by,omitempty"`
	CutoverReason      *string         `json:"cutover_reason,omitempty"`
	Environment        string          `json:"environment"` // whose freezes and maintenance windows apply to the cutover
	DecidedBy          *string         `json:"decided_by,omitempty"`
	DecisionNote       *string         `json:"decision_note,omitempty"`
	EvidenceID         *string         `json:"evidence_id,omitempty"`
	Error              *string         `json:"error,omitempty"`
	CreatedBy          string          `json:"created_by"`
	CreatedAt          time.Time       `json:"created_at"`
	UpdatedAt          time.Time       `json:"updated_at"`
}

func (s *Service) registryConnection(ctx context.Context, tx pgx.Tx, id, role, kind string) (*discovery.Connection, error) {
	if id == "" {
		return nil, bad("%s_connection_id is required", role)
	}
	c, err := s.Discovery.Get(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if c.Status == "retired" {
		return nil, discovery.ErrRetired
	}
	if want := map[string]string{"oci": "oci_registry", "git": "git", "grafana": "grafana", "restic": "restic", "vm": "libvirt", "k8s": "kubernetes"}[kind]; c.Provider != want {
		return nil, bad("connection %s (%s) is not a %s connection", c.Name, c.Provider, want)
	}
	return c, nil
}

// CreateRegistry validates and records a registry migration; nothing runs until a sync.
func (s *Service) CreateRegistry(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, in RegistryInput) (*RegistryMigration, error) {
	if in.Name == "" || len(in.Name) > 120 {
		return nil, bad("name is required (at most 120 characters)")
	}
	if len(in.Repositories) > 200 {
		return nil, bad("at most 200 repositories per migration")
	}
	if in.Kind == "" {
		in.Kind = "oci"
	}
	re := registryRepoRe
	if in.Kind == "restic" {
		if len(in.Repositories) > 0 || in.TargetPrefix != "" {
			return nil, bad("backup migrations copy every snapshot; repositories and target_prefix are not used")
		}
	} else if in.Kind == "grafana" {
		re = regexp.MustCompile(`^[A-Za-z0-9_-]{1,40}$`) // folder uids; empty means everything
		if in.TargetPrefix != "" {
			return nil, bad("target_prefix is not used for Grafana migrations: uids are kept")
		}
	} else if in.Kind == "vm" {
		re = regexp.MustCompile(`^[a-z][a-z0-9-]{1,62}$`) // machine names
		if len(in.Repositories) == 0 || len(in.Repositories) > 50 {
			return nil, bad("name the machines to migrate (at most 50)")
		}
		if in.TargetPrefix != "" {
			return nil, bad("target_prefix is not used for machine migrations: names are kept")
		}
	} else if in.Kind == "k8s" {
		re = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`) // namespaces
		if len(in.Repositories) == 0 || len(in.Repositories) > 50 {
			return nil, bad("name the namespaces to migrate (at most 50)")
		}
		for _, ns := range in.Repositories {
			if strings.HasPrefix(ns, "kube-") || ns == "default" {
				return nil, bad("namespace %s belongs to the cluster; migrate application namespaces", ns)
			}
		}
		if in.TargetPrefix != "" && !regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,20}$`).MatchString(in.TargetPrefix) {
			return nil, bad("target_prefix must be a short lowercase prefix for the target namespaces, such as dr-")
		}
	} else if in.Kind == "git" {
		re = gitRepoRe
		if len(in.Repositories) == 0 {
			return nil, bad("name the repositories (owner/name) to migrate")
		}
		if in.TargetPrefix != "" && !regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}$`).MatchString(in.TargetPrefix) {
			return nil, bad("target_prefix must be an owner name")
		}
	} else if in.TargetPrefix != "" && !registryRepoRe.MatchString(in.TargetPrefix) {
		return nil, bad("invalid target_prefix")
	}
	for _, r := range in.Repositories {
		if !re.MatchString(r) || strings.Contains(r, "..") {
			return nil, bad("invalid repository name %q", r)
		}
	}
	src, err := s.registryConnection(ctx, tx, in.SourceConnectionID, "source", in.Kind)
	if err != nil {
		return nil, err
	}
	dst, err := s.registryConnection(ctx, tx, in.TargetConnectionID, "target", in.Kind)
	if err != nil {
		return nil, err
	}
	if src.ID == dst.ID && (in.TargetPrefix == "" || in.Kind == "grafana" || in.Kind == "restic" || in.Kind == "vm") {
		return nil, bad("source and target are the same registry; set a target_prefix")
	}
	if in.Repositories == nil {
		in.Repositories = []string{}
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO registry_migrations(id,tenant_id,cell_id,name,source_connection_id,target_connection_id,repositories,target_prefix,status,created_by,kind)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'created',$9,$10)`, id, tenantID, cellID, in.Name, src.ID, dst.ID, in.Repositories, in.TargetPrefix, actor, in.Kind); err != nil {
		return nil, err
	}
	if err := s.registryAudit(ctx, tx, tenantID, cellID, actor, "registry_migration.created", id, map[string]any{"source_connection_id": src.ID,
		"target_connection_id": dst.ID, "repositories": in.Repositories, "target_prefix": in.TargetPrefix, "kind": in.Kind}); err != nil {
		return nil, err
	}
	return s.GetRegistry(ctx, tx, id)
}

func (s *Service) registryAudit(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, action, id string, payload map[string]any) error {
	_, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: kindOf(actor), Action: action, Target: "registry_migration:" + id,
		Outcome: "success", Payload: payload})
	return err
}

const registryCols = `id,kind,name,source_connection_id,target_connection_id,repositories,target_prefix,status,pass,sync_result,verification,verified_at,
	cutover_requested_by,cutover_reason,decided_by,decision_note,evidence_id::text,error,created_by,created_at,updated_at,environment`

func scanRegistry(r pgx.Row) (*RegistryMigration, error) {
	m := &RegistryMigration{}
	var sr, ver []byte
	err := r.Scan(&m.ID, &m.Kind, &m.Name, &m.SourceConnectionID, &m.TargetConnectionID, &m.Repositories, &m.TargetPrefix, &m.Status, &m.Pass, &sr, &ver, &m.VerifiedAt,
		&m.CutoverRequestedBy, &m.CutoverReason, &m.DecidedBy, &m.DecisionNote, &m.EvidenceID, &m.Error, &m.CreatedBy, &m.CreatedAt, &m.UpdatedAt, &m.Environment)
	m.SyncResult, m.Verification = sr, ver
	return m, err
}

// GetRegistry returns a registry migration.
func (s *Service) GetRegistry(ctx context.Context, tx pgx.Tx, id string) (*RegistryMigration, error) {
	m, err := scanRegistry(tx.QueryRow(ctx, `SELECT `+registryCols+` FROM registry_migrations WHERE id=$1`, id))
	if err == pgx.ErrNoRows {
		return nil, notFound("registry migration")
	}
	return m, err
}

func (s *Service) lockRegistry(ctx context.Context, tx pgx.Tx, id string) (*RegistryMigration, error) {
	m, err := scanRegistry(tx.QueryRow(ctx, `SELECT `+registryCols+` FROM registry_migrations WHERE id=$1 FOR UPDATE`, id))
	if err == pgx.ErrNoRows {
		return nil, notFound("registry migration")
	}
	return m, err
}

// ListRegistries lists registry migrations without their per-tag results.
func (s *Service) ListRegistries(ctx context.Context, tx pgx.Tx, kind string, before string) ([]RegistryMigration, error) {
	rows, err := tx.Query(ctx, `SELECT id,kind,name,source_connection_id,target_connection_id,repositories,target_prefix,status,pass,NULL::jsonb,NULL::jsonb,verified_at,
		cutover_requested_by,cutover_reason,decided_by,decision_note,evidence_id::text,error,created_by,created_at,updated_at,environment
		FROM registry_migrations WHERE kind=$1 AND ($2='' OR (created_at,id) < (SELECT created_at,id FROM registry_migrations WHERE id=nullif($2,'')::uuid)) ORDER BY created_at DESC, id DESC LIMIT 200`, kind, before)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RegistryMigration{}
	for rows.Next() {
		m, err := scanRegistry(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *m)
	}
	return out, rows.Err()
}

func (s *Service) startRegistryPass(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string, verify bool) (*RegistryMigration, error) {
	m, err := s.lockRegistry(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	kind, status, action := jobs.KindRegistrySync, "syncing", "registry_migration.sync_started"
	if verify {
		kind, status, action = jobs.KindRegistryVerify, "verifying", "registry_migration.verify_started"
		if m.Status != "synced" && m.Status != "verified" {
			return nil, conflict("registry migration is %s; verify after a sync pass", m.Status)
		}
	} else {
		switch m.Status {
		case "created", "synced", "verified", "failed":
		default:
			return nil, conflict("registry migration is %s; a sync can start when no pass is running and before cutover", m.Status)
		}
		m.Pass++
	}
	src, err := s.registryConnection(ctx, tx, m.SourceConnectionID, "source", m.Kind)
	if err != nil {
		return nil, err
	}
	dst, err := s.registryConnection(ctx, tx, m.TargetConnectionID, "target", m.Kind)
	if err != nil {
		return nil, err
	}
	runID, err := s.Engine.StartRun(ctx, tx, tenantID, cellID, "registry_migration", fmt.Sprintf("registry:%s:%d:%s:%d", id, m.Pass, status, time.Now().UnixNano()), id, actor)
	if err != nil {
		return nil, err
	}
	in := jobs.RegistryInput{MigrationID: id, Pass: m.Pass, Connection: src.Ref(), Target: dst.Ref(), Repositories: m.Repositories, TargetPrefix: m.TargetPrefix, MaxTags: RegistryMaxTags}
	if _, err := s.Engine.Enqueue(ctx, tx, workflow.Spec{TenantID: tenantID, CellID: cellID, RunID: runID, Pool: jobs.PoolTransfers, Kind: kind,
		Key: "registry:" + runID, MaxAttempts: 3, Input: in}); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE registry_migrations SET status=$2, pass=$3, error=NULL, updated_at=now() WHERE id=$1`, id, status, m.Pass); err != nil {
		return nil, err
	}
	if err := s.registryAudit(ctx, tx, tenantID, cellID, actor, action, id, map[string]any{"pass": m.Pass}); err != nil {
		return nil, err
	}
	return s.GetRegistry(ctx, tx, id)
}

// StartRegistrySync starts a copy pass.
func (s *Service) StartRegistrySync(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string) (*RegistryMigration, error) {
	return s.startRegistryPass(ctx, tx, tenantID, cellID, actor, id, false)
}

// StartRegistryVerify starts a verification pass.
func (s *Service) StartRegistryVerify(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string) (*RegistryMigration, error) {
	return s.startRegistryPass(ctx, tx, tenantID, cellID, actor, id, true)
}

// RequestRegistryCutover asks for cutover after a clean verification.
func (s *Service) RequestRegistryCutover(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id, reason, environment string) (*RegistryMigration, error) {
	m, err := s.lockRegistry(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if reason == "" || len(reason) > 500 {
		return nil, bad("reason is required (at most 500 characters)")
	}
	if environment == "" {
		environment = "production"
	}
	if _, err := change.Holds(ctx, tx, tenantID, environment); err != nil {
		return nil, holdErr(err)
	}
	if m.Status != "verified" {
		return nil, conflict("registry migration is %s; cutover needs a clean verification after the last sync", m.Status)
	}
	if _, err := tx.Exec(ctx, `UPDATE registry_migrations SET status='cutover_pending', cutover_requested_by=$2, cutover_reason=$3, environment=$4, decided_by=NULL, decision_note=NULL,
		updated_at=now() WHERE id=$1`, id, actor, reason, environment); err != nil {
		return nil, err
	}
	if err := s.registryAudit(ctx, tx, tenantID, cellID, actor, "registry_migration.cutover_requested", id, map[string]any{"reason": reason, "environment": environment}); err != nil {
		return nil, err
	}
	return s.GetRegistry(ctx, tx, id)
}

// DecideRegistryCutover approves or rejects; the requester cannot decide. During a change freeze or
// outside the maintenance windows it takes an admin or owner (roles are the caller's) and a note.
func (s *Service) DecideRegistryCutover(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string, roles []string, id string, approve bool, note string) (*RegistryMigration, error) {
	m, err := s.lockRegistry(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if m.Status != "cutover_pending" {
		return nil, conflict("registry migration is %s; no cutover is waiting for a decision", m.Status)
	}
	if m.CutoverRequestedBy != nil && *m.CutoverRequestedBy == actor {
		return nil, &Error{403, "the requester cannot decide their own cutover"}
	}
	if !approve {
		if _, err := tx.Exec(ctx, `UPDATE registry_migrations SET status='verified', decided_by=$2, decision_note=$3, updated_at=now() WHERE id=$1`, id, actor, note); err != nil {
			return nil, err
		}
		return s.GetRegistry(ctx, tx, id)
	}
	if m.VerifiedAt == nil || time.Since(*m.VerifiedAt) > TreeCheckMaxAge {
		return nil, conflict("the last verification is older than %s and says nothing about what was written since; reject this request, sync and verify again", TreeCheckMaxAge)
	}
	holds, err := change.PassHolds(ctx, tx, tenantID, m.Environment, roles, note)
	if err != nil {
		return nil, holdErr(err)
	}
	var ver jobs.RegistryResult
	if err := json.Unmarshal(m.Verification, &ver); err != nil {
		return nil, err
	}
	manifest := make([]map[string]any, 0, len(ver.Tags))
	for _, t := range ver.Tags {
		manifest = append(manifest, map[string]any{"repository": t.Repository, "tag": t.Tag, "target_repository": t.TargetRepository, "digest": t.Digest})
	}
	req, _ := evidence.NewItem("migration", map[string]any{"name": m.Name, "source_connection_id": m.SourceConnectionID, "target_connection_id": m.TargetConnectionID,
		"repositories": m.Repositories, "target_prefix": m.TargetPrefix, "passes": m.Pass, "requested_by": derefOr(m.CutoverRequestedBy, ""),
		"reason": derefOr(m.CutoverReason, ""), "approved_by": actor, "note": note, "environment": m.Environment, "overridden": holds})
	vi, _ := evidence.NewItem("verification", json.RawMessage(m.Verification))
	mi, _ := evidence.NewItem("manifest", manifest)
	summary := map[string]any{"registry_migration_id": id, "tags": len(ver.Tags), "repositories": ver.Repositories, "passes": m.Pass, "all_verified": ver.OK}
	ev, err := s.Evidence.Save(ctx, tx, tenantID, cellID, &evidence.Bundle{Subject: "registry_migration:" + id, Kind: "registry_migration", CreatedAt: time.Now().UTC(),
		Items: []evidence.BundleItem{req, vi, mi}, Summary: summary})
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE registry_migrations SET status='cut_over', decided_by=$2, decision_note=$3, evidence_id=$4, updated_at=now() WHERE id=$1`,
		id, actor, note, ev.ID); err != nil {
		return nil, err
	}
	if err := s.registryAudit(ctx, tx, tenantID, cellID, actor, "registry_migration.cut_over", id, summary); err != nil {
		return nil, err
	}
	summary["evidence_id"] = ev.ID
	if _, err := events.Publish(ctx, tx, tenantID, cellID, "registry_migration.cut_over", id, "", summary); err != nil {
		return nil, err
	}
	return s.GetRegistry(ctx, tx, id)
}

func (s *Service) onRegistrySuccess(ctx context.Context, tx pgx.Tx, job *workflow.Job, result json.RawMessage) error {
	var in jobs.RegistryInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return err
	}
	var res jobs.RegistryResult
	if err := json.Unmarshal(result, &res); err != nil {
		return err
	}
	m, err := s.lockRegistry(ctx, tx, in.MigrationID)
	if err != nil {
		return err
	}
	verify := job.Kind == jobs.KindRegistryVerify
	if (verify && m.Status != "verifying") || (!verify && m.Status != "syncing") {
		return s.Engine.FinishRun(ctx, tx, job.RunID, "succeeded", "")
	}
	ev, payload := "registry_migration.synced", map[string]any{"registry_migration_id": m.ID, "pass": m.Pass, "tags": len(res.Tags), "counts": res.Counts,
		"bytes_copied": res.BytesCopied, "ok": res.OK}
	if verify {
		ev = "registry_migration.verified"
		next := "synced"
		if res.OK {
			next = "verified"
		}
		_, err = tx.Exec(ctx, `UPDATE registry_migrations SET status=$2, verification=$3, verified_at=CASE WHEN $4 THEN now() ELSE NULL END, updated_at=now() WHERE id=$1`,
			m.ID, next, result, res.OK)
	} else {
		// A sync invalidates the previous verification.
		_, err = tx.Exec(ctx, `UPDATE registry_migrations SET status='synced', sync_result=$2, verification=NULL, verified_at=NULL, updated_at=now() WHERE id=$1`, m.ID, result)
	}
	if err != nil {
		return err
	}
	if err := s.Engine.FinishRun(ctx, tx, job.RunID, "succeeded", ""); err != nil {
		return err
	}
	if err := s.registryAudit(ctx, tx, job.TenantID, job.CellID, "worker", ev, m.ID, payload); err != nil {
		return err
	}
	_, err = events.Publish(ctx, tx, job.TenantID, job.CellID, ev, job.RunID, job.ID, payload)
	return err
}

func (s *Service) onRegistryFailure(ctx context.Context, tx pgx.Tx, job *workflow.Job, class, msg string) error {
	var in jobs.RegistryInput
	_ = json.Unmarshal(job.Input, &in)
	if _, err := tx.Exec(ctx, `UPDATE registry_migrations SET status='failed', error=$2, updated_at=now() WHERE id=$1 AND status IN ('syncing','verifying')`,
		in.MigrationID, class+": "+msg); err != nil {
		return err
	}
	if _, err := events.Publish(ctx, tx, job.TenantID, job.CellID, "registry_migration.failed", job.RunID, job.ID, map[string]any{"registry_migration_id": in.MigrationID,
		"error": class + ": " + msg}); err != nil {
		return err
	}
	return s.Engine.FinishRun(ctx, tx, job.RunID, "failed", msg)
}
