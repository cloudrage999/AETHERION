package migration

// Database version, schema and data upgrades (CAP-MIG-021). An upgrade is a migration whose
// target runs a newer server version: the target schema can be provisioned from the source
// snapshot, the data is copied and validated by the normal chunked engine, and the
// assessment lists what changes between the two versions.

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/events"
	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/internal/workflow"
	"github.com/aetherion/aetherion/pkg/provider"
)

// Upgrade compares the source and target servers.
type Upgrade struct {
	SourceVersion string   `json:"source_version"`
	TargetVersion string   `json:"target_version"`
	SourceMajor   int      `json:"source_major"`
	TargetMajor   int      `json:"target_major"`
	Direction     string   `json:"direction"` // same | upgrade | downgrade | unknown
	Blockers      []string `json:"blockers"`
	Warnings      []string `json:"warnings"`
	Notes         []string `json:"notes"`
}

// major returns the PostgreSQL major version from server_version_num.
func major(num int) int {
	if num >= 100000 {
		return num / 10000
	}
	return num / 100 // 9.6 -> 906
}

// versionChange is a documented PostgreSQL change that matters to a logical upgrade.
type versionChange struct {
	in     int    // first major version with the change
	check  string // removed_type:<t> | removed_extension:<e> | note
	detail string
}

var versionChanges = []versionChange{
	{12, "removed_type:abstime", "the abstime type was removed in PostgreSQL 12"},
	{12, "removed_type:reltime", "the reltime type was removed in PostgreSQL 12"},
	{12, "removed_type:tinterval", "the tinterval type was removed in PostgreSQL 12"},
	{13, "removed_extension:chkpass", "the chkpass extension was removed in PostgreSQL 11"},
	{15, "note", "PostgreSQL 15 no longer grants CREATE on the public schema to every role; re-grant it on the target if applications rely on it"},
	{17, "removed_extension:adminpack", "the adminpack extension was removed in PostgreSQL 17"},
}

func assessUpgrade(src, dst provider.SchemaSnapshot) *Upgrade {
	u := &Upgrade{SourceVersion: src.ServerVersion, TargetVersion: dst.ServerVersion, SourceMajor: major(src.VersionNum), TargetMajor: major(dst.VersionNum),
		Blockers: []string{}, Warnings: []string{}, Notes: []string{}}
	switch {
	case src.Engine != "" && dst.Engine != "" && src.Engine != dst.Engine:
		u.Direction = "heterogeneous"
		u.Notes = append(u.Notes, fmt.Sprintf("%s (%s) to %s (%s): column types are translated (see the source snapshot's translations), rows are staged on the target, mapped, checksummed and validated against a full re-read of the source", src.Engine, src.ServerVersion, dst.Engine, dst.ServerVersion))
		for _, t := range src.Translations {
			u.Warnings = append(u.Warnings, "translation: "+t)
		}
		return u
	case src.VersionNum == 0 || dst.VersionNum == 0:
		u.Direction = "unknown"
		u.Warnings = append(u.Warnings, "server versions could not be compared")
	case u.TargetMajor > u.SourceMajor:
		u.Direction = "upgrade"
	case u.TargetMajor < u.SourceMajor:
		u.Direction = "downgrade"
		u.Blockers = append(u.Blockers, fmt.Sprintf("the target runs PostgreSQL %d, older than the source's %d; downgrades are not supported", u.TargetMajor, u.SourceMajor))
	default:
		u.Direction = "same"
	}
	if u.Direction == "upgrade" {
		u.Notes = append(u.Notes, fmt.Sprintf("logical upgrade from PostgreSQL %d to %d: data is copied table by table and validated; the source is not modified", u.SourceMajor, u.TargetMajor))
		for _, c := range versionChanges {
			if c.in <= u.SourceMajor || c.in > u.TargetMajor {
				continue
			}
			kind, name, _ := strings.Cut(c.check, ":")
			switch kind {
			case "removed_type":
				for _, t := range src.Tables {
					for _, col := range t.Columns {
						if col.Type == name {
							u.Blockers = append(u.Blockers, fmt.Sprintf("%s.%s: %s", t.Name, col.Name, c.detail))
						}
					}
				}
			case "removed_extension":
				if slices.Contains(src.Extensions, name) {
					u.Blockers = append(u.Blockers, c.detail)
				}
			default:
				u.Notes = append(u.Notes, c.detail)
			}
		}
	}
	if len(dst.AvailableExtensions) > 0 {
		for _, e := range src.Extensions {
			if !slices.Contains(dst.AvailableExtensions, e) {
				u.Blockers = append(u.Blockers, "extension "+e+" is installed on the source but not available on the target server")
			}
		}
	}
	if src.Encoding != "" && dst.Encoding != "" && src.Encoding != dst.Encoding {
		if dst.Encoding == "UTF8" {
			u.Warnings = append(u.Warnings, "encoding changes from "+src.Encoding+" to UTF8; values are converted on copy")
		} else {
			u.Blockers = append(u.Blockers, "the target database encoding is "+dst.Encoding+", not "+src.Encoding+"; characters may not convert")
		}
	}
	if src.Collation != "" && dst.Collation != "" && (src.Collation != dst.Collation || src.LocaleProvider != dst.LocaleProvider) {
		u.Warnings = append(u.Warnings, fmt.Sprintf("default collation changes from %s (%s) to %s (%s): text sorts and comparisons may order differently; indexes are built fresh on the target",
			src.Collation, src.LocaleProvider, dst.Collation, dst.LocaleProvider))
	}
	return u
}

// Provision creates the target schema and the source's missing tables on the target, then
// re-assesses the migration. Existing target tables are never changed.
func (s *Service) Provision(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id string, tables []string) (*Migration, error) {
	m, err := s.Get(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if !slices.Contains([]string{"draft", "assessed", "failed"}, m.Status) {
		return nil, conflict("migration is %s; the target can only be provisioned before any copy", m.Status)
	}
	var copied bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM migration_runs WHERE migration_id=$1 AND kind<>'dry_run')`, id).Scan(&copied); err != nil {
		return nil, err
	}
	if copied {
		return nil, conflict("data has already been copied for this migration; provision a new migration instead")
	}
	for _, t := range tables {
		if !identRe.MatchString(t) {
			return nil, bad("invalid table name %q", t)
		}
	}
	src, dst, err := s.refs(ctx, tx, m)
	if err != nil {
		return nil, err
	}
	runID, err := s.Engine.StartRun(ctx, tx, tenantID, cellID, "migration.provision", "migration:"+id, id, actor)
	if err != nil {
		return nil, err
	}
	if _, err := s.Engine.Enqueue(ctx, tx, workflow.Spec{TenantID: tenantID, CellID: cellID, RunID: runID, Pool: jobs.PoolMigration, Kind: jobs.KindMigProvision,
		Key: "migration-provision:" + runID, Input: jobs.MigrationInput{MigrationID: id, Connection: src, Target: dst, SourceSchema: m.SourceSchema,
			TargetSchema: m.TargetSchema, Tables: tables}, MaxAttempts: 1}); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE migrations SET status='provisioning', provision_error=NULL WHERE id=$1`, id); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "migration.provision_requested", id, map[string]any{"tables": tables}); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

func (s *Service) onProvision(ctx context.Context, tx pgx.Tx, job *workflow.Job, result json.RawMessage) error {
	var in jobs.MigrationInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return err
	}
	var res provider.ProvisionResult
	if err := json.Unmarshal(result, &res); err != nil {
		return fmt.Errorf("decode provision result: %w", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE migrations SET status='draft', provision=$2 WHERE id=$1 AND status='provisioning'`, in.MigrationID, result); err != nil {
		return err
	}
	if err := s.Engine.FinishRun(ctx, tx, job.RunID, "succeeded", ""); err != nil {
		return err
	}
	if err := s.audit(ctx, tx, job.TenantID, job.CellID, "worker", "migration.provisioned", in.MigrationID, map[string]any{"created": res.Created,
		"skipped": res.Skipped, "foreign_keys": res.ForeignKeys, "indexes": res.Indexes}); err != nil {
		return err
	}
	if _, err := events.Publish(ctx, tx, job.TenantID, job.CellID, "migration.provisioned", job.RunID, job.ID, map[string]any{"migration_id": in.MigrationID,
		"schema_created": res.SchemaCreated, "tables_created": len(res.Created), "tables_skipped": len(res.Skipped)}); err != nil {
		return err
	}
	// The target changed, so the assessment (and the default mapping) are computed again.
	_, err := s.Assess(ctx, tx, job.TenantID, job.CellID, "system:migration-provisioner", in.MigrationID)
	return err
}

func (s *Service) onProvisionFailure(ctx context.Context, tx pgx.Tx, job *workflow.Job, class, msg string) error {
	var in jobs.MigrationInput
	_ = json.Unmarshal(job.Input, &in)
	if _, err := tx.Exec(ctx, `UPDATE migrations SET status=CASE WHEN assessment IS NULL THEN 'draft' ELSE 'assessed' END, provision_error=$2 WHERE id=$1 AND status='provisioning'`,
		in.MigrationID, class+": "+msg); err != nil {
		return err
	}
	return s.Engine.FinishRun(ctx, tx, job.RunID, "failed", msg)
}
