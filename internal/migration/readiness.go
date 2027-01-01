package migration

// What a second person should know before a cutover (CAP-MIG-014): what depends on the source and the
// target, whether there is a backup to go back to, and whether the environment may be touched now.
// It is read when the cutover is asked for and again when it is decided.

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/change"
	"github.com/aetherion/aetherion/internal/nexus"
)

// BackupMaxAge is how old the source's last good backup may be at a cutover that gives no reason for
// going on without one.
const BackupMaxAge = 24 * time.Hour

// States of a readiness check.
const (
	CheckOK      = "ok"
	CheckWarning = "warning" // worth knowing; does not stop the cutover
	CheckBlocked = "blocked" // stops it, or needs what the detail says
	CheckUnknown = "unknown"
)

// Check is one line of a readiness report.
type Check struct {
	ID     string `json:"id"` // final_check | backup | target_backup | holds | source_impact | target_impact | references
	State  string `json:"state"`
	Detail string `json:"detail"`
}

// Affected is something outside the migrated schema that depends on it.
type Affected struct {
	ID         string  `json:"id"`
	Name       string  `json:"name"`
	Type       string  `json:"type"`
	Confidence float64 `json:"confidence"`
}

// SideImpact is what the resource graph knows about one side of a migration.
type SideImpact struct {
	Level    string     `json:"level"` // graph_derived, or unknown when the schema is not in the graph
	Schema   string     `json:"schema"`
	Affected []Affected `json:"affected"`
	More     int        `json:"more"` // affected but not listed
	Unknowns []string   `json:"unknowns"`
}

// Readiness is the whole report.
type Readiness struct {
	Environment string        `json:"environment"`
	CheckedAt   time.Time     `json:"checked_at"`
	Ready       bool          `json:"ready"` // no check is blocked
	Checks      []Check       `json:"checks"`
	Holds       []change.Hold `json:"holds"`
	Source      *SideImpact   `json:"source"`
	Target      *SideImpact   `json:"target"`
	// References act on the source connection and keep doing so after the cutover until somebody
	// moves them, for example with a provider replacement.
	References []Dependent `json:"references"`
}

const maxAffected = 100

// side walks the graph from the entity of a schema and leaves out what is moved along with it.
func side(ctx context.Context, tx pgx.Tx, connectionID, schema string) (*SideImpact, error) {
	out := &SideImpact{Level: nexus.LevelUnknown, Schema: schema, Affected: []Affected{}, Unknowns: []string{}}
	var id, ref string
	err := tx.QueryRow(ctx, `SELECT e.id::text,e.provider_ref FROM entities e WHERE e.connection_id=$1 AND e.name=$2 AND e.lifecycle_state='active'
		AND (e.type LIKE '%.schema' OR e.type LIKE '%.database') ORDER BY (e.type LIKE '%.schema') DESC, e.last_seen DESC LIMIT 1`, connectionID, schema).Scan(&id, &ref)
	if err == pgx.ErrNoRows {
		out.Unknowns = append(out.Unknowns, "the schema is not in the resource graph; run discovery on the connection to see what depends on it")
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	imp, err := nexus.BlastRadius(ctx, tx, id, 6)
	if err != nil {
		return nil, err
	}
	out.Level = imp.Level
	for _, u := range imp.Unknowns {
		out.Unknowns = append(out.Unknowns, u.Question+" "+u.ResolvedBy)
	}
	ids := make([]string, 0, len(imp.Impacted))
	for _, e := range imp.Impacted {
		ids = append(ids, e.ID)
	}
	rows, err := tx.Query(ctx, `SELECT id::text FROM entities WHERE id::text=ANY($1) AND connection_id=$2 AND starts_with(provider_ref,$3)`, ids, connectionID, ref+"/")
	if err != nil {
		return nil, err
	}
	inside, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	moved := map[string]bool{}
	for _, x := range inside {
		moved[x] = true
	}
	for _, e := range imp.Impacted {
		if moved[e.ID] {
			continue
		}
		if len(out.Affected) == maxAffected {
			out.More++
			continue
		}
		out.Affected = append(out.Affected, Affected{ID: e.ID, Name: e.Name, Type: e.Type, Confidence: e.Confidence})
	}
	return out, nil
}

func (i *SideImpact) check(id, side string) Check {
	n := len(i.Affected) + i.More
	switch {
	case i.Level == nexus.LevelUnknown:
		return Check{id, CheckUnknown, side + ": " + strings.Join(i.Unknowns, "; ")}
	case n == 0:
		return Check{id, CheckOK, side + ": nothing outside the schema is known to depend on it"}
	}
	var names []string
	for _, a := range i.Affected[:min(5, len(i.Affected))] {
		names = append(names, a.Name)
	}
	more := ""
	if n > len(names) {
		more = fmt.Sprintf(" and %d more", n-len(names))
	}
	return Check{id, CheckWarning, fmt.Sprintf("%s: %d known to depend on it: %s%s", side, n, strings.Join(names, ", "), more)}
}

// sourceBackup judges the newest good backup of the source schema.
func sourceBackup(ctx context.Context, tx pgx.Tx, m *Migration, reason string) (Check, error) {
	var at time.Time
	var verified bool
	err := tx.QueryRow(ctx, `SELECT completed_at,status='verified' FROM backups WHERE connection_id=$1 AND $2=ANY(schemas) AND status IN ('completed','verified') AND completed_at IS NOT NULL
		ORDER BY (completed_at>now()-$3::interval AND status='verified') DESC, completed_at DESC LIMIT 1`, m.SourceConnectionID, m.SourceSchema, fmt.Sprintf("%d seconds", int(BackupMaxAge.Seconds()))).Scan(&at, &verified)
	if err != nil && err != pgx.ErrNoRows {
		return Check{}, err
	}
	what := "there is no good backup of the source schema"
	if err == nil {
		age := time.Since(at)
		if age <= BackupMaxAge {
			if verified {
				return Check{"backup", CheckOK, "the source schema was backed up " + ago(age) + " ago, and a test restore of that backup matched"}, nil
			}
			return Check{"backup", CheckWarning, "the source schema was backed up " + ago(age) + " ago, but no test restore of that backup has finished"}, nil
		}
		what = "the last good backup of the source schema is " + ago(age) + " old"
	}
	if reason != "" {
		return Check{"backup", CheckWarning, what + "; going on without one because: " + reason}, nil
	}
	return Check{"backup", CheckBlocked, fmt.Sprintf("%s; take one (at most %d hours old), or say in no_backup_reason why none is needed", what, int(BackupMaxAge.Hours()))}, nil
}

func ago(d time.Duration) string {
	if d < time.Hour {
		return fmt.Sprintf("%d min", int(d.Minutes()))
	}
	if d < 48*time.Hour {
		return fmt.Sprintf("%d h", int(d.Hours()))
	}
	return fmt.Sprintf("%d days", int(d.Hours()/24))
}

// Readiness reads the report of a migration. An empty environment is the one of its newest cutover
// request, or production.
func (s *Service) Readiness(ctx context.Context, tx pgx.Tx, tenantID, migID, environment string) (*Readiness, error) {
	m, err := s.Get(ctx, tx, migID)
	if err != nil {
		return nil, err
	}
	as, err := s.Approvals(ctx, tx, migID)
	if err != nil {
		return nil, err
	}
	var last *Approval
	for i := range as {
		if as[i].Kind == "cutover" {
			last = &as[i]
		}
	}
	reason := ""
	if last != nil && last.Status == "pending" {
		reason = last.NoBackupReason
		if environment == "" {
			environment = last.Environment
		}
	}
	return s.readiness(ctx, tx, tenantID, m, environment, reason, last)
}

func (s *Service) readiness(ctx context.Context, tx pgx.Tx, tenantID string, m *Migration, environment, noBackup string, a *Approval) (*Readiness, error) {
	if environment == "" {
		environment = "production"
	}
	r := &Readiness{Environment: environment, CheckedAt: time.Now().UTC(), Checks: []Check{}, References: []Dependent{}}
	var err error
	if r.Holds, err = change.Holds(ctx, tx, tenantID, environment); err != nil {
		return nil, holdErr(err)
	}
	if a != nil && a.Status == "pending" && a.RunID != nil {
		c, err := s.finalCheck(ctx, tx, *a.RunID)
		if err != nil {
			return nil, err
		}
		r.Checks = append(r.Checks, c)
	}
	b, err := sourceBackup(ctx, tx, m, noBackup)
	if err != nil {
		return nil, err
	}
	r.Checks = append(r.Checks, b)
	var covered bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM backup_policies WHERE connection_id=$1 AND enabled AND $2=ANY(schemas))`, m.TargetConnectionID, m.TargetSchema).Scan(&covered); err != nil {
		return nil, err
	}
	if covered {
		r.Checks = append(r.Checks, Check{"target_backup", CheckOK, "a backup policy covers the target schema"})
	} else {
		r.Checks = append(r.Checks, Check{"target_backup", CheckWarning, "no backup policy covers the target schema, which holds the only current data after the cutover"})
	}
	if len(r.Holds) == 0 {
		r.Checks = append(r.Checks, Check{"holds", CheckOK, "no change freeze, and " + environment + " may be changed now"})
	}
	for _, h := range r.Holds {
		r.Checks = append(r.Checks, Check{"holds", CheckWarning, h.Message})
	}
	if r.Source, err = side(ctx, tx, m.SourceConnectionID, m.SourceSchema); err != nil {
		return nil, err
	}
	if r.Target, err = side(ctx, tx, m.TargetConnectionID, m.TargetSchema); err != nil {
		return nil, err
	}
	r.Checks = append(r.Checks, r.Source.check("source_impact", "source schema "+m.SourceSchema), r.Target.check("target_impact", "target schema "+m.TargetSchema))
	if p, err := s.planReplacement(ctx, tx, m.SourceConnectionID, m.TargetConnectionID); err == nil && len(p.Dependents) > 0 {
		r.References = p.Dependents
		r.Checks = append(r.Checks, Check{"references", CheckWarning, fmt.Sprintf("%d objects in AETHERION act on the source connection and keep doing so until they are moved", len(p.Dependents))})
	}
	r.Ready = true
	for _, c := range r.Checks {
		r.Ready = r.Ready && c.State != CheckBlocked
	}
	return r, nil
}

// refuse reports what blocks the cutover.
func (r *Readiness) refuse() error {
	for _, c := range r.Checks {
		if c.State == CheckBlocked {
			return &Error{Code: 409, Msg: c.Detail, Details: map[string]any{"readiness": r}}
		}
	}
	return nil
}

// finalCheck judges the final validation of a cutover request.
func (s *Service) finalCheck(ctx context.Context, tx pgx.Tx, runID string) (Check, error) {
	var status string
	var accepted *bool
	var finished *time.Time
	if err := tx.QueryRow(ctx, `SELECT status, accepted, finished_at FROM migration_runs WHERE id=$1`, runID).Scan(&status, &accepted, &finished); err != nil {
		return Check{}, err
	}
	switch {
	case status == "planning" || status == "running" || status == "validating" || status == "paused":
		return Check{"final_check", CheckBlocked, "the final validation is still " + status}, nil
	case status != "succeeded" || accepted == nil || !*accepted:
		return Check{"final_check", CheckBlocked, "the final validation has not passed"}, nil
	case finished == nil || time.Since(*finished) > FinalCheckMaxAge:
		return Check{"final_check", CheckBlocked, fmt.Sprintf("the final validation is older than %s", FinalCheckMaxAge)}, nil
	}
	return Check{"final_check", CheckOK, "the final validation passed " + ago(time.Since(*finished)) + " ago"}, nil
}

// holdErr turns a refusal of the change module into one of this module.
func holdErr(err error) error {
	switch e := err.(type) {
	case *change.ErrInvalid:
		return bad("%s", e.Msg)
	case *change.ErrForbidden:
		return forbidden("%s", e.Msg)
	}
	return err
}
