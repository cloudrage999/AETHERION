// Package updates governs updates of the installation itself. AETHERION checks whether an update may
// start, has a second administrator approve it, and holds new changes while a person installs it.
// The new version then checks itself. AETHERION never installs anything: it has no rights over the
// machine it runs on.
package updates

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
)

// Error is a typed failure.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func fail(code int, f string, a ...any) error { return &Error{code, fmt.Sprintf(f, a...)} }

const (
	// BackupAge is how old the backup may be when the installation starts.
	BackupAge = 24 * time.Hour
	// ApprovalAge is how long an approval is good for.
	ApprovalAge = 7 * 24 * time.Hour
	// GiveUp is when an update that the new version never confirmed counts as failed.
	GiveUp = 2 * time.Hour
	// Settle is how long the new version waits for a worker to finish a job before it reports
	// without one.
	Settle = 10 * time.Minute
)

// Service keeps the updates of one cell.
type Service struct {
	DB      *db.DB
	CellID  string
	Version string // of the running control plane
}

// Check is one thing that was looked at. A "block" stops the start unless someone says why not.
type Check struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	State  string `json:"state"` // pass | warn | block
	Detail string `json:"detail"`
}

// Backup is the manifest that scripts/backup.sh writes next to a backup.
type Backup struct {
	Format     string            `json:"format"`
	CreatedAt  time.Time         `json:"created_at"`
	Migrations string            `json:"migrations"`
	Files      map[string]string `json:"files"`
	GivenBy    string            `json:"given_by"`
	GivenAt    time.Time         `json:"given_at"`
}

// Counts are records that an update must not lose.
type Counts struct {
	Organizations int64 `json:"organizations"`
	Users         int64 `json:"users"`
	Changes       int64 `json:"changes"`
	Evidence      int64 `json:"evidence"`
}

// Update is one update of the installation.
type Update struct {
	ID            string     `json:"id"`
	FromVersion   string     `json:"from_version"`
	ToVersion     string     `json:"to_version"`
	Package       string     `json:"package"` // what gets installed: an image digest, a bundle, a release
	Note          string     `json:"note"`
	Status        string     `json:"status"`
	RequestedBy   string     `json:"requested_by"`
	RequestedAt   time.Time  `json:"requested_at"`
	ApprovedBy    *string    `json:"approved_by,omitempty"`
	ApprovedAt    *time.Time `json:"approved_at,omitempty"`
	ApprovedAlone bool       `json:"approved_alone"`
	Backup        *Backup    `json:"backup,omitempty"`
	StartedBy     *string    `json:"started_by,omitempty"`
	StartedAt     *time.Time `json:"started_at,omitempty"`
	StartChecks   []Check    `json:"start_checks,omitempty"`
	WaivedReason  string     `json:"waived_reason,omitempty"`
	Before        *Counts    `json:"before,omitempty"`
	SeenAt        *time.Time `json:"seen_at,omitempty"` // when the new version first ran
	FinishedAt    *time.Time `json:"finished_at,omitempty"`
	Result        []Check    `json:"result,omitempty"`
	ClosedBy      *string    `json:"closed_by,omitempty"`
	CloseReason   string     `json:"close_reason,omitempty"`
	// Checks as they are now, until the installation starts.
	Checks []Check `json:"checks,omitempty"`

	requesterID string
}

const cols = `id,from_version,to_version,package,note,status,requested_by,requester_id::text,requested_at,approved_by,approved_at,approved_alone,backup,
	started_by,started_at,start_checks,waived_reason,before,seen_at,finished_at,result,closed_by,close_reason`

func scan(r pgx.Row) (*Update, error) {
	u := &Update{}
	err := r.Scan(&u.ID, &u.FromVersion, &u.ToVersion, &u.Package, &u.Note, &u.Status, &u.RequestedBy, &u.requesterID, &u.RequestedAt, &u.ApprovedBy, &u.ApprovedAt, &u.ApprovedAlone, &u.Backup,
		&u.StartedBy, &u.StartedAt, &u.StartChecks, &u.WaivedReason, &u.Before, &u.SeenAt, &u.FinishedAt, &u.Result, &u.ClosedBy, &u.CloseReason)
	return u, db.NotFound(err)
}

// Same says whether two version names mean the same version: v1.2.0 and 1.2.0 do.
func Same(a, b string) bool { return strings.TrimPrefix(a, "v") == strings.TrimPrefix(b, "v") }

var numbers = regexp.MustCompile(`^v?(\d+)\.(\d+)\.(\d+)`)

// older says whether a comes before b by its three numbers; false when either has none.
func older(a, b string) bool {
	x, y := numbers.FindStringSubmatch(a), numbers.FindStringSubmatch(b)
	if x == nil || y == nil {
		return false
	}
	for i := 1; i <= 3; i++ {
		m, _ := strconv.Atoi(x[i])
		n, _ := strconv.Atoi(y[i])
		if m != n {
			return m < n
		}
	}
	return false
}

// Person is the platform administrator who acts.
type Person struct{ ID, Actor string }

// List returns the updates, newest first.
func (s *Service) List(ctx context.Context, tx pgx.Tx) ([]*Update, error) {
	rows, err := tx.Query(ctx, `SELECT `+cols+` FROM platform_updates WHERE cell_id=$1 ORDER BY requested_at DESC LIMIT 100`, s.CellID)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (*Update, error) { return scan(r) })
	if err != nil {
		return nil, err
	}
	for _, u := range out {
		if u.Status == "requested" || u.Status == "approved" {
			if u.Checks, err = s.checks(ctx, tx, u); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// Get returns one update.
func (s *Service) Get(ctx context.Context, tx pgx.Tx, id string) (*Update, error) {
	u, err := s.lock(ctx, tx, id, false)
	if err == nil && (u.Status == "requested" || u.Status == "approved") {
		u.Checks, err = s.checks(ctx, tx, u)
	}
	return u, err
}

func (s *Service) lock(ctx context.Context, tx pgx.Tx, id string, forUpdate bool) (*Update, error) {
	q := `SELECT ` + cols + ` FROM platform_updates WHERE id=$1 AND cell_id=$2`
	if forUpdate {
		q += ` FOR UPDATE`
	}
	return scan(tx.QueryRow(ctx, q, id, s.CellID))
}

// Input asks for an update.
type Input struct {
	ToVersion string `json:"to_version"`
	Package   string `json:"package"`
	Note      string `json:"note"`
}

var versionRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,99}$`)

// Request asks for an update to a version.
func (s *Service) Request(ctx context.Context, tx pgx.Tx, by Person, in Input) (*Update, error) {
	in.ToVersion, in.Package, in.Note = strings.TrimSpace(in.ToVersion), strings.TrimSpace(in.Package), strings.TrimSpace(in.Note)
	switch {
	case !versionRe.MatchString(in.ToVersion):
		return nil, fail(400, "to_version must be the exact version that the new programs report, such as v1.4.0")
	case Same(in.ToVersion, s.Version):
		return nil, fail(409, "%s is running already", s.Version)
	case in.Note == "" || len(in.Note) > 2000:
		return nil, fail(400, "say why this update is made (up to 2000 characters)")
	case len(in.Package) > 500:
		return nil, fail(400, "package is at most 500 characters")
	}
	u, err := scan(tx.QueryRow(ctx, `INSERT INTO platform_updates(id,cell_id,from_version,to_version,package,note,status,requested_by,requester_id)
		VALUES ($1,$2,$3,$4,$5,$6,'requested',$7,$8) ON CONFLICT (cell_id) WHERE status IN ('requested','approved','installing') DO NOTHING RETURNING `+cols,
		ids.New(), s.CellID, s.Version, in.ToVersion, in.Package, in.Note, by.Actor, by.ID))
	if err == db.ErrNotFound {
		return nil, fail(409, "another update is open; finish or cancel it first")
	}
	if err != nil {
		return nil, err
	}
	if err := s.record(ctx, tx, u, by.Actor, "requested", "success", map[string]any{"package": u.Package, "note": u.Note}); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, u.ID)
}

// SetBackup attaches the manifest of the backup that the update can go back to.
func (s *Service) SetBackup(ctx context.Context, tx pgx.Tx, id string, by Person, b Backup) (*Update, error) {
	u, err := s.lock(ctx, tx, id, true)
	if err != nil {
		return nil, err
	}
	if u.Status != "requested" && u.Status != "approved" {
		return nil, fail(409, "the update is %s", u.Status)
	}
	if b.Format != "aetherion.backup/v1" || b.CreatedAt.IsZero() || b.Files["db.dump"] == "" {
		return nil, fail(400, "this is not the manifest.json that scripts/backup.sh writes")
	}
	if b.CreatedAt.After(time.Now().Add(5 * time.Minute)) {
		return nil, fail(400, "the backup is dated in the future")
	}
	b.GivenBy, b.GivenAt = by.Actor, time.Now().UTC()
	if _, err := tx.Exec(ctx, `UPDATE platform_updates SET backup=$2 WHERE id=$1`, id, b); err != nil {
		return nil, err
	}
	if err := s.record(ctx, tx, u, by.Actor, "backup_named", "success", map[string]any{"created_at": b.CreatedAt, "files": b.Files}); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

// Approve lets the update start. Somebody else than who asked must do it, unless the installation
// has no other administrator; then the record says so.
func (s *Service) Approve(ctx context.Context, tx pgx.Tx, id string, by Person) (*Update, error) {
	u, err := s.lock(ctx, tx, id, true)
	if err != nil {
		return nil, err
	}
	if u.Status != "requested" {
		return nil, fail(409, "the update is %s", u.Status)
	}
	alone := by.ID == u.requesterID
	if alone {
		var others int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM users WHERE is_platform_admin AND NOT disabled AND id<>$1`, by.ID).Scan(&others); err != nil {
			return nil, err
		}
		if others > 0 {
			return nil, fail(403, "another platform administrator must approve an update that you asked for")
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE platform_updates SET status='approved',approved_by=$2,approved_at=now(),approved_alone=$3 WHERE id=$1`, id, by.Actor, alone); err != nil {
		return nil, err
	}
	if err := s.record(ctx, tx, u, by.Actor, "approved", "success", map[string]any{"package": u.Package, "no_second_administrator": alone}); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

// Start records that the installation begins now. The checks run once more; what blocks needs a
// reason, which is kept.
func (s *Service) Start(ctx context.Context, tx pgx.Tx, id string, by Person, reason string) (*Update, error) {
	u, err := s.lock(ctx, tx, id, true)
	if err != nil {
		return nil, err
	}
	if u.Status != "approved" {
		return nil, fail(409, "the update is %s; only an approved one can start", u.Status)
	}
	if time.Since(*u.ApprovedAt) > ApprovalAge {
		return nil, fail(409, "the approval is older than %d days; cancel this update and ask again", int(ApprovalAge.Hours()/24))
	}
	if !Same(u.FromVersion, s.Version) {
		return nil, fail(409, "this update was approved for %s, but %s is running; cancel it and ask again", u.FromVersion, s.Version)
	}
	cs, err := s.checks(ctx, tx, u)
	if err != nil {
		return nil, err
	}
	reason = strings.TrimSpace(reason)
	if len(reason) > 1000 {
		return nil, fail(400, "reason is at most 1000 characters")
	}
	var open []string
	for _, c := range cs {
		if c.State == "block" {
			open = append(open, c.Detail)
		}
	}
	if len(open) == 0 {
		reason = ""
	} else if reason == "" {
		return nil, fail(409, "not ready: %s. Give a reason to start anyway", strings.Join(open, "; "))
	}
	before, err := s.count(ctx, tx)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE platform_updates SET status='installing',started_by=$2,started_at=now(),start_checks=$3,waived_reason=$4,before=$5 WHERE id=$1`, id, by.Actor, cs, reason, before); err != nil {
		return nil, err
	}
	if err := s.record(ctx, tx, u, by.Actor, "started", "success", map[string]any{"checks": cs, "waived_reason": reason}); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

// Cancel closes an update that will not be made, or that was undone.
func (s *Service) Cancel(ctx context.Context, tx pgx.Tx, id string, by Person, reason string) (*Update, error) {
	if reason = strings.TrimSpace(reason); reason == "" || len(reason) > 1000 {
		return nil, fail(400, "say why (up to 1000 characters)")
	}
	u, err := s.lock(ctx, tx, id, true)
	if err != nil {
		return nil, err
	}
	if !slices.Contains([]string{"requested", "approved", "installing"}, u.Status) {
		return nil, fail(409, "the update is %s", u.Status)
	}
	if _, err := tx.Exec(ctx, `UPDATE platform_updates SET status='cancelled',closed_by=$2,close_reason=$3,finished_at=now() WHERE id=$1`, id, by.Actor, reason); err != nil {
		return nil, err
	}
	if err := s.record(ctx, tx, u, by.Actor, "cancelled", "success", map[string]any{"reason": reason, "was": u.Status}); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

// record writes to the audit log of every organization the requester belongs to, as other
// installation-wide actions do.
func (s *Service) record(ctx context.Context, tx pgx.Tx, u *Update, actor, action, outcome string, payload map[string]any) error {
	rows, err := tx.Query(ctx, `SELECT o.id::text,o.cell_id FROM memberships m JOIN organizations o ON o.id=m.tenant_id WHERE m.user_id=$1 ORDER BY o.id`, u.requesterID)
	if err != nil {
		return err
	}
	type org struct{ id, cell string }
	orgs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (o org, err error) { err = r.Scan(&o.id, &o.cell); return })
	if err != nil {
		return err
	}
	payload["from_version"], payload["to_version"] = u.FromVersion, u.ToVersion
	kind := "user"
	if actor == "system" {
		kind = "system"
	}
	for _, o := range orgs {
		if _, err := audit.Append(ctx, tx, o.id, o.cell, audit.Entry{Actor: actor, ActorKind: kind, Action: "platform.update_" + action, Target: "platform_update:" + u.ID, Outcome: outcome, Payload: payload}); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) count(ctx context.Context, tx pgx.Tx) (c Counts, err error) {
	err = tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM organizations),(SELECT count(*) FROM users),(SELECT count(*) FROM change_requests),(SELECT count(*) FROM evidence)`).
		Scan(&c.Organizations, &c.Users, &c.Changes, &c.Evidence)
	return c, err
}

// ---- before ----

func (s *Service) checks(ctx context.Context, tx pgx.Tx, u *Update) ([]Check, error) {
	out := []Check{{ID: "version", Title: "Version", State: "pass", Detail: fmt.Sprintf("from %s to %s", u.FromVersion, u.ToVersion)}}
	if older(u.ToVersion, u.FromVersion) {
		out[0].State, out[0].Detail = "block", fmt.Sprintf("%s is older than %s, and an older version does not start on a newer database", u.ToVersion, u.FromVersion)
	}

	b := Check{ID: "backup", Title: "Backup", State: "block"}
	switch {
	case u.Backup == nil:
		b.Detail = "no backup is named; updates change the database, and the way back is a restore"
	case time.Since(u.Backup.CreatedAt) > BackupAge:
		b.Detail = fmt.Sprintf("the backup was made %s, more than %d hours ago", u.Backup.CreatedAt.UTC().Format("2006-01-02 15:04 MST"), int(BackupAge.Hours()))
	default:
		var now []string
		if err := tx.QueryRow(ctx, `SELECT coalesce(array_agg(version ORDER BY version),'{}') FROM schema_migrations`).Scan(&now); err != nil {
			return nil, err
		}
		have := strings.Split(u.Backup.Migrations, ",")
		slices.Sort(have)
		if !slices.Equal(now, have) {
			b.Detail = "the backup is of another database or an earlier version: its migrations differ from those here"
			break
		}
		b.State = "pass"
		b.Detail = fmt.Sprintf("made %s, as its manifest says. AETHERION cannot open the file, so try a restore before you rely on it", u.Backup.CreatedAt.UTC().Format("2006-01-02 15:04 MST"))
	}
	out = append(out, b)

	var changes, leased int
	if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM change_requests WHERE cell_id=$1 AND status IN ('executing','executed','verifying')),
		(SELECT count(*) FROM jobs WHERE cell_id=$1 AND status='leased' AND lease_expires_at>now())`, s.CellID).Scan(&changes, &leased); err != nil {
		return nil, err
	}
	w := Check{ID: "work", Title: "Running work", State: "pass", Detail: "no change is running"}
	if changes > 0 {
		w.State, w.Detail = "block", fmt.Sprintf("%d changes are running; wait until they end", changes)
	} else if leased > 0 {
		w.State, w.Detail = "warn", fmt.Sprintf("no change is running; workers hold %d other jobs, which are tried again when they are cut off", leased)
	}
	out = append(out, w)

	rows, err := tx.Query(ctx, `SELECT o.slug||': '||f.name FROM change_freezes f JOIN organizations o ON o.id=f.tenant_id
		WHERE f.cell_id=$1 AND f.ended_at IS NULL AND f.starts_at<=now() AND f.ends_at>now() AND (f.environments='{}' OR 'production'=ANY(f.environments)) ORDER BY 1 LIMIT 20`, s.CellID)
	if err != nil {
		return nil, err
	}
	frozen, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	f := Check{ID: "freeze", Title: "Change freezes", State: "pass", Detail: "no freeze covers production"}
	if len(frozen) > 0 {
		f.State, f.Detail = "block", "a freeze covers production ("+strings.Join(frozen, ", ")+")"
	}
	return append(out, f), nil
}

// ---- after ----

// Tick lets the running version confirm an update, or gives up on one nobody finished.
func (s *Service) Tick(ctx context.Context) error {
	return s.DB.System(ctx, func(tx pgx.Tx) error {
		u, err := scan(tx.QueryRow(ctx, `SELECT `+cols+` FROM platform_updates WHERE cell_id=$1 AND status='installing' FOR UPDATE SKIP LOCKED`, s.CellID))
		if err == db.ErrNotFound {
			return nil
		}
		if err != nil {
			return err
		}
		if !Same(u.ToVersion, s.Version) {
			if time.Since(*u.StartedAt) < GiveUp {
				return nil
			}
			return s.finish(ctx, tx, u, []Check{{ID: "version", Title: "Version", State: "block", Detail: fmt.Sprintf("%s still runs %d hours after the start", s.Version, int(GiveUp.Hours()))}})
		}
		if u.SeenAt == nil {
			_, err := tx.Exec(ctx, `UPDATE platform_updates SET seen_at=now() WHERE id=$1`, u.ID)
			return err
		}
		var done, stuck int
		if err := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE status='succeeded' AND finished_at>$2), count(*) FILTER (WHERE status='queued' AND next_run_at<now()-interval '5 minutes')
			FROM jobs WHERE cell_id=$1`, s.CellID, *u.SeenAt).Scan(&done, &stuck); err != nil {
			return err
		}
		if done == 0 && time.Since(*u.SeenAt) < Settle {
			return nil
		}
		w := Check{ID: "work", Title: "Workers", State: "pass", Detail: fmt.Sprintf("workers finished %d jobs since", done)}
		switch {
		case done == 0 && stuck > 0:
			w.State, w.Detail = "block", fmt.Sprintf("%d jobs wait and no worker takes them", stuck)
		case done == 0:
			w.State, w.Detail = "warn", "no job has run since, so workers are not confirmed"
		}
		cs, err := s.verify(ctx, tx, u)
		if err != nil {
			return err
		}
		return s.finish(ctx, tx, u, append(cs, w))
	})
}

func (s *Service) verify(ctx context.Context, tx pgx.Tx, u *Update) ([]Check, error) {
	out := []Check{{ID: "version", Title: "Version", State: "pass", Detail: s.Version + " runs"}}
	var steps []string
	if err := tx.QueryRow(ctx, `SELECT coalesce(array_agg(version ORDER BY version),'{}') FROM schema_migrations WHERE applied_at>=$1`, *u.StartedAt).Scan(&steps); err != nil {
		return nil, err
	}
	d := "the database needed no change"
	if len(steps) > 0 {
		d = fmt.Sprintf("%d database changes were made: %s", len(steps), strings.Join(steps, ", "))
	}
	out = append(out, Check{ID: "database", Title: "Database", State: "pass", Detail: d})

	now, err := s.count(ctx, tx)
	if err != nil {
		return nil, err
	}
	k := Check{ID: "records", Title: "Records", State: "pass", Detail: fmt.Sprintf("all %d organizations, %d people, %d changes and %d pieces of evidence are there", now.Organizations, now.Users, now.Changes, now.Evidence)}
	if b := u.Before; b == nil {
		k.State, k.Detail = "warn", "nothing was counted before the start"
	} else if now.Organizations < b.Organizations || now.Users < b.Users || now.Changes < b.Changes || now.Evidence < b.Evidence {
		was, _ := json.Marshal(b)
		is, _ := json.Marshal(now)
		k.State, k.Detail = "block", fmt.Sprintf("there are fewer records than before: %s before, %s now", was, is)
	}
	out = append(out, k)

	rows, err := tx.Query(ctx, `SELECT id::text,slug FROM organizations ORDER BY slug`)
	if err != nil {
		return nil, err
	}
	type org struct{ id, slug string }
	orgs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (o org, err error) { err = r.Scan(&o.id, &o.slug); return })
	if err != nil {
		return nil, err
	}
	var broken []string
	for _, o := range orgs {
		v, err := audit.Verify(ctx, tx, o.id)
		if err != nil {
			return nil, err
		}
		if !v.Valid {
			broken = append(broken, o.slug)
		}
	}
	a := Check{ID: "audit", Title: "Audit logs", State: "pass", Detail: fmt.Sprintf("the audit logs of %d organizations verify", len(orgs))}
	if len(broken) > 0 {
		a.State, a.Detail = "block", "these audit logs do not verify: "+strings.Join(broken, ", ")
	}
	return append(out, a), nil
}

func (s *Service) finish(ctx context.Context, tx pgx.Tx, u *Update, cs []Check) error {
	status, outcome := "verified", "success"
	if slices.ContainsFunc(cs, func(c Check) bool { return c.State == "block" }) {
		status, outcome = "failed", "failure"
	}
	if _, err := tx.Exec(ctx, `UPDATE platform_updates SET status=$2,finished_at=now(),result=$3 WHERE id=$1`, u.ID, status, cs); err != nil {
		return err
	}
	return s.record(ctx, tx, u, "system", status, outcome, map[string]any{"checks": cs})
}

// Run runs Tick until ctx ends.
func (s *Service) Run(ctx context.Context, every time.Duration, log *slog.Logger) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if err := s.Tick(ctx); err != nil && ctx.Err() == nil {
			log.Warn("checking the update of this installation", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
