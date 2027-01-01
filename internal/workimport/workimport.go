// Package workimport migrates project work from a forge into AETHERION (CAP-MIG-031): issues
// become work items with their comments, milestones become milestones, and wiki pages become
// knowledge-center documents. A worker reads the forge through the connection's credentials;
// the control plane only maps the export. Imports are re-runnable: items are matched by their
// external key, comments by their external id and pages and milestones through a reference
// table, so a second run updates what changed and duplicates nothing. A dry run reports what
// would happen without writing.
package workimport

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/discovery"
	"github.com/aetherion/aetherion/internal/evidence"
	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/pm"
	"github.com/aetherion/aetherion/internal/providers"
	"github.com/aetherion/aetherion/internal/workflow"
	"github.com/aetherion/aetherion/pkg/clip"
	"github.com/aetherion/aetherion/pkg/provider"
)

// Error is a typed failure with an HTTP-like status.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func bad(f string, a ...any) error { return &Error{400, fmt.Sprintf(f, a...)} }

var (
	repoRe   = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$`)
	prefixRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)
	slugBad  = regexp.MustCompile(`[^a-z0-9]+`)
	prioRe   = regexp.MustCompile(`(?i)^(?:priority|prio|p)[/: -]*(critical|urgent|high|medium|normal|low|[0-3])$`)
)

// Service wires work imports.
type Service struct {
	Engine    *workflow.Engine
	Registry  *providers.Registry
	Discovery *discovery.Service
	Evidence  *evidence.Service
	PM        *pm.Service
}

// Options shape the mapping.
type Options struct {
	// UserMap maps forge logins to AETHERION user ids, for assignees.
	UserMap map[string]string `json:"user_map,omitempty"`
	// TypeLabels maps a forge label (case-insensitive) to an item type; defaults cover bug,
	// feature, enhancement and epic.
	TypeLabels map[string]string `json:"type_labels,omitempty"`
	// DocPrefix starts the slug of every imported wiki page (default: the repository name).
	DocPrefix string              `json:"doc_prefix,omitempty"`
	Limits    provider.WorkLimits `json:"limits"`
}

// Input starts an import.
type Input struct {
	ConnectionID string  `json:"connection_id"`
	Repository   string  `json:"repository"`
	DryRun       bool    `json:"dry_run"`
	Options      Options `json:"options"`
}

// Report says what an import did, or would do on a dry run.
type Report struct {
	Milestones Counts   `json:"milestones"`
	Items      Counts   `json:"items"`
	Comments   Counts   `json:"comments"`
	Pages      Counts   `json:"pages"`
	Types      []string `json:"types"`
	// UnmappedUsers are assignees with no entry in user_map; their items stay unassigned.
	UnmappedUsers []string `json:"unmapped_users"`
	// Conflicts are source objects that could not be imported, with the reason.
	Conflicts []string `json:"conflicts"`
	Truncated []string `json:"truncated"`
	// Warnings are parts of the source the forge could not deliver.
	Warnings []string `json:"warnings"`
	// ExportSHA256 fingerprints the forge export the report was computed from.
	ExportSHA256 string `json:"export_sha256"`
}

// Counts are per-kind outcomes.
type Counts struct {
	Created   int `json:"created"`
	Updated   int `json:"updated"`
	Unchanged int `json:"unchanged"`
}

// Import is one import run.
type Import struct {
	ID           string     `json:"id"`
	ConnectionID string     `json:"connection_id"`
	Repository   string     `json:"repository"`
	DryRun       bool       `json:"dry_run"`
	Options      Options    `json:"options"`
	Status       string     `json:"status"`
	Report       *Report    `json:"report,omitempty"`
	EvidenceID   *string    `json:"evidence_id,omitempty"`
	Error        *string    `json:"error,omitempty"`
	CreatedBy    string     `json:"created_by"`
	CreatedAt    time.Time  `json:"created_at"`
	FinishedAt   *time.Time `json:"finished_at,omitempty"`
}

var defaultTypes = map[string]string{"bug": "bug", "kind/bug": "bug", "type/bug": "bug", "feature": "story", "enhancement": "story",
	"kind/feature": "story", "kind/enhancement": "story", "type/feature": "story", "epic": "epic", "kind/epic": "epic"}

var itemTypes = []string{"epic", "story", "task", "bug", "issue", "change"}

// Start validates the input and queues the export on a worker.
func (s *Service) Start(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, corrID string, in Input) (*Import, error) {
	if !repoRe.MatchString(in.Repository) || strings.Contains(in.Repository, "..") {
		return nil, bad("repository must be owner/name")
	}
	if !ids.Valid(in.ConnectionID) {
		return nil, bad("connection_id is required")
	}
	o := in.Options
	if o.DocPrefix == "" {
		o.DocPrefix = slug(in.Repository[strings.Index(in.Repository, "/")+1:])
	}
	if !prefixRe.MatchString(o.DocPrefix) {
		return nil, bad("doc_prefix must be lowercase letters, digits and dashes (at most 40)")
	}
	if len(o.UserMap) > 1000 || len(o.TypeLabels) > 200 {
		return nil, bad("user_map is limited to 1000 entries and type_labels to 200")
	}
	for login, uid := range o.UserMap {
		if !ids.Valid(uid) || login == "" {
			return nil, bad("user_map maps a forge login to an AETHERION user id")
		}
	}
	for l, t := range o.TypeLabels {
		if !slices.Contains(itemTypes, t) || l == "" {
			return nil, bad("type_labels values must be one of %s", strings.Join(itemTypes, ", "))
		}
	}
	c, err := s.Discovery.Get(ctx, tx, in.ConnectionID)
	if err != nil {
		return nil, err
	}
	p, ok := s.Registry.Get(c.Provider)
	if !ok {
		return nil, bad("provider %s is not installed", c.Provider)
	}
	if _, ok := p.(provider.WorkSource); !ok {
		return nil, bad("connection %s (%s) cannot export issues or wikis", c.Name, c.Provider)
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO work_imports (id,tenant_id,cell_id,connection_id,repository,dry_run,options,created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		id, tenantID, cellID, c.ID, in.Repository, in.DryRun, o, actor); err != nil {
		if db.IsUniqueViolation(err) {
			return nil, &Error{409, "an import of this repository from this connection is already running"}
		}
		return nil, err
	}
	runID, err := s.Engine.StartRun(ctx, tx, tenantID, cellID, "work.import", "work_import:"+id, corrID, actor)
	if err != nil {
		return nil, err
	}
	if _, err := s.Engine.Enqueue(ctx, tx, workflow.Spec{TenantID: tenantID, CellID: cellID, RunID: runID, Pool: jobs.PoolMigration, Kind: jobs.KindWorkImport,
		Key: "work_import:" + id, Input: jobs.WorkImportInput{ImportID: id, Connection: c.Ref(), Repository: in.Repository, Limits: o.Limits}, MaxAttempts: 3}); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "work.import_started", Target: "work_import:" + id,
		Outcome: "success", Payload: map[string]any{"repository": in.Repository, "connection_id": c.ID, "dry_run": in.DryRun}}); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

const cols = `id::text, connection_id::text, repository, dry_run, options, status, report, evidence_id::text, error, created_by, created_at, finished_at`

func scan(r pgx.Row) (*Import, error) {
	var x Import
	err := r.Scan(&x.ID, &x.ConnectionID, &x.Repository, &x.DryRun, &x.Options, &x.Status, &x.Report, &x.EvidenceID, &x.Error, &x.CreatedBy, &x.CreatedAt, &x.FinishedAt)
	return &x, err
}

// Get reads an import.
func (s *Service) Get(ctx context.Context, tx pgx.Tx, id string) (*Import, error) {
	if !ids.Valid(id) {
		return nil, &Error{404, "import not found"}
	}
	x, err := scan(tx.QueryRow(ctx, `SELECT `+cols+` FROM work_imports WHERE id=$1`, id))
	return x, db.NotFound(err)
}

// List lists imports, newest first.
func (s *Service) List(ctx context.Context, tx pgx.Tx, before string) ([]Import, error) {
	rows, err := tx.Query(ctx, `SELECT `+cols+` FROM work_imports WHERE ($1='' OR (created_at,id) < (SELECT created_at,id FROM work_imports WHERE id=nullif($1,'')::uuid)) ORDER BY created_at DESC, id DESC LIMIT 200`, before)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Import{}
	for rows.Next() {
		x, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *x)
	}
	return out, rows.Err()
}

// Register installs the job handlers.
func (s *Service) Register() {
	s.Engine.Register(jobs.KindWorkImport, workflow.Handler{OnSuccess: s.onDone, OnFailure: s.onFailed})
}

func (s *Service) onFailed(ctx context.Context, tx pgx.Tx, job *workflow.Job, class, msg string) error {
	var in jobs.WorkImportInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `UPDATE work_imports SET status='failed', error=$2, finished_at=now() WHERE id=$1`, in.ImportID, class+": "+msg)
	return err
}

func (s *Service) onDone(ctx context.Context, tx pgx.Tx, job *workflow.Job, result json.RawMessage) error {
	var in jobs.WorkImportInput
	if err := json.Unmarshal(job.Input, &in); err != nil {
		return err
	}
	var ex provider.WorkExport
	if err := json.Unmarshal(result, &ex); err != nil {
		return err
	}
	imp, err := s.Get(ctx, tx, in.ImportID)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(result)
	m := &mapper{s: s, tx: tx, tenant: job.TenantID, cell: job.CellID, imp: imp, ex: &ex,
		rep: &Report{ExportSHA256: hex.EncodeToString(sum[:]), UnmappedUsers: []string{}, Conflicts: []string{}, Truncated: ex.Truncated, Types: []string{}}}
	if m.rep.Truncated == nil {
		m.rep.Truncated = []string{}
	}
	m.rep.Warnings = ex.Warnings
	if m.rep.Warnings == nil {
		m.rep.Warnings = []string{}
	}
	if err := m.run(ctx); err != nil {
		return err
	}
	b := &evidence.Bundle{Subject: "work_import:" + imp.ID, Kind: "work_import", CreatedAt: time.Now().UTC(),
		Summary: map[string]any{"repository": imp.Repository, "dry_run": imp.DryRun, "items": m.rep.Items, "pages": m.rep.Pages, "export_sha256": m.rep.ExportSHA256}}
	it, err := evidence.NewItem("report", m.rep)
	if err != nil {
		return err
	}
	b.Items = append(b.Items, it)
	rec, err := s.Evidence.Save(ctx, tx, job.TenantID, job.CellID, b)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE work_imports SET status='done', report=$2, evidence_id=$3, finished_at=now() WHERE id=$1`, imp.ID, m.rep, rec.ID); err != nil {
		return err
	}
	_, err = audit.Append(ctx, tx, job.TenantID, job.CellID, audit.Entry{Actor: "system", ActorKind: "system", Action: "work.import_done", Target: "work_import:" + imp.ID,
		Outcome: "success", Payload: map[string]any{"dry_run": imp.DryRun, "items": m.rep.Items, "pages": m.rep.Pages, "milestones": m.rep.Milestones}})
	return err
}

type mapper struct {
	s      *Service
	tx     pgx.Tx
	tenant string
	cell   string
	imp    *Import
	ex     *provider.WorkExport
	rep    *Report
	miles  map[string]string // source title -> milestone id
}

func (m *mapper) actor() string { return m.imp.CreatedBy }

// try runs fn in a savepoint, so one rejected object does not abort the whole import. A
// refusal is rolled back to the savepoint and returned, so the caller can report it.
func (m *mapper) try(ctx context.Context, fn func(pgx.Tx) error) error {
	sp, err := m.tx.Begin(ctx)
	if err != nil {
		return err
	}
	if err := fn(sp); err != nil {
		_ = sp.Rollback(ctx)
		return err
	}
	return sp.Commit(ctx)
}

func (m *mapper) run(ctx context.Context) error {
	m.miles = map[string]string{}
	for _, ms := range m.ex.Milestones {
		if err := m.milestone(ctx, ms); err != nil {
			return err
		}
	}
	unmapped, types := map[string]bool{}, map[string]bool{}
	for _, is := range m.ex.Issues {
		if err := m.issue(ctx, is, unmapped, types); err != nil {
			return err
		}
	}
	for u := range unmapped {
		m.rep.UnmappedUsers = append(m.rep.UnmappedUsers, u)
	}
	for t := range types {
		m.rep.Types = append(m.rep.Types, t)
	}
	sort.Strings(m.rep.UnmappedUsers)
	sort.Strings(m.rep.Types)
	for _, pg := range m.ex.Pages {
		if err := m.page(ctx, pg); err != nil {
			return err
		}
	}
	return nil
}

func (m *mapper) ref(ctx context.Context, kind, key string) (local, digest string, err error) {
	err = m.tx.QueryRow(ctx, `SELECT local_ref, digest FROM work_import_refs WHERE system=$1 AND repository=$2 AND kind=$3 AND ext_key=$4`,
		m.ex.System, m.imp.Repository, kind, key).Scan(&local, &digest)
	if err == pgx.ErrNoRows {
		return "", "", nil
	}
	return local, digest, err
}

func (m *mapper) setRef(ctx context.Context, kind, key, local, digest string) error {
	_, err := m.tx.Exec(ctx, `INSERT INTO work_import_refs (tenant_id,cell_id,system,repository,kind,ext_key,local_ref,digest) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
		ON CONFLICT (tenant_id,system,repository,kind,ext_key) DO UPDATE SET local_ref=EXCLUDED.local_ref, digest=EXCLUDED.digest`,
		m.tenant, m.cell, m.ex.System, m.imp.Repository, kind, key, local, digest)
	return err
}

// milestone reuses a milestone imported before or one with the same name; otherwise creates it.
func (m *mapper) milestone(ctx context.Context, ms provider.WorkMilestone) error {
	local, _, err := m.ref(ctx, "milestone", ms.Title)
	if err != nil {
		return err
	}
	if local != "" {
		m.miles[ms.Title] = local
		m.rep.Milestones.Unchanged++
		return nil
	}
	ex, err := m.s.PM.MilestoneByName(ctx, m.tx, ms.Title)
	if err != nil {
		return err
	}
	if ex != nil {
		m.miles[ms.Title] = ex.ID
		m.rep.Milestones.Unchanged++
		if m.imp.DryRun {
			return nil
		}
		return m.setRef(ctx, "milestone", ms.Title, ex.ID, "")
	}
	m.rep.Milestones.Created++
	if m.imp.DryRun {
		m.miles[ms.Title] = "dry-run"
		return nil
	}
	var due *string
	if ms.Due != "" {
		due = &ms.Due
	}
	var created *pm.Milestone
	if err := m.try(ctx, func(tx pgx.Tx) (err error) {
		created, err = m.s.PM.CreateMilestone(ctx, tx, m.tenant, m.cell, m.actor(), pm.MilestoneInput{Name: ms.Title, Description: ms.Description, DueDate: due})
		return err
	}); err != nil {
		m.rep.Conflicts = append(m.rep.Conflicts, "milestone "+ms.Title+": "+err.Error())
		m.rep.Milestones.Created--
		return nil
	}
	if ms.State == "closed" {
		if _, err := m.tx.Exec(ctx, `UPDATE pm_milestones SET status='closed' WHERE id=$1`, created.ID); err != nil {
			return err
		}
	}
	m.miles[ms.Title] = created.ID
	return m.setRef(ctx, "milestone", ms.Title, created.ID, "")
}

func (m *mapper) typeOf(labels []string) string {
	for _, l := range labels {
		k := strings.ToLower(l)
		for from, to := range m.imp.Options.TypeLabels {
			if strings.ToLower(from) == k {
				return to
			}
		}
		if t, ok := defaultTypes[k]; ok {
			return t
		}
	}
	return "task"
}

func priorityOf(labels []string) string {
	for _, l := range labels {
		if g := prioRe.FindStringSubmatch(l); g != nil {
			switch strings.ToLower(g[1]) {
			case "critical", "urgent", "0":
				return "p0"
			case "high", "1":
				return "p1"
			case "low", "3":
				return "p3"
			}
			return "p2"
		}
	}
	return "p2"
}

func normLabels(labels []string) []string {
	out := []string{}
	for _, l := range labels {
		l = strings.TrimSpace(strings.ToLower(l))
		if l != "" && len(l) <= 50 && !slices.Contains(out, l) {
			out = append(out, l)
		}
	}
	sort.Strings(out)
	return out
}

// issue creates or updates the item linked to the issue, then adds new comments.
func (m *mapper) issue(ctx context.Context, is provider.WorkIssue, unmapped, types map[string]bool) error {
	key := m.imp.Repository + "#" + fmt.Sprint(is.Number)
	title := strings.TrimSpace(is.Title)
	if len([]rune(title)) > 300 {
		title = string([]rune(title)[:299]) + "…"
	}
	typ := m.typeOf(is.Labels)
	types[typ] = true
	status := "todo"
	if is.State == "closed" {
		status = "done"
	}
	prio := priorityOf(is.Labels)
	labels := normLabels(is.Labels)
	var assignee *string
	for _, a := range is.Assignees {
		if uid, ok := m.imp.Options.UserMap[a]; ok {
			assignee = &uid
			break
		}
		unmapped[a] = true
	}
	var milestone *string
	if is.Milestone != "" {
		if id, ok := m.miles[is.Milestone]; ok && id != "dry-run" {
			milestone = &id
		}
	}
	var due *string
	if is.Due != "" {
		due = &is.Due
	}
	desc := is.Body
	if is.Author != "" {
		desc = strings.TrimSpace(desc + "\n\n---\nImported from " + is.URL + " (opened by " + is.Author + ")")
	}
	sys, url := m.ex.System, is.URL
	cur, err := m.s.PM.ItemByExt(ctx, m.tx, sys, key)
	if err != nil {
		return err
	}
	in := pm.ItemInput{Type: typ, Title: &title, Description: &desc, Status: &status, Priority: &prio, Labels: &labels, MilestoneID: milestone,
		AssigneeID: assignee, DueDate: due, ExtSystem: &sys, ExtKey: &key, ExtURL: &url}
	var itemID string
	switch {
	case cur == nil:
		m.rep.Items.Created++
		m.rep.Comments.Created += len(is.Comments)
		if m.imp.DryRun {
			return nil
		}
		var x *pm.Item
		if err := m.try(ctx, func(tx pgx.Tx) (err error) {
			x, err = m.s.PM.CreateItem(ctx, tx, m.tenant, m.cell, m.actor(), in)
			return err
		}); err != nil {
			m.rep.Items.Created--
			m.rep.Comments.Created -= len(is.Comments)
			m.rep.Conflicts = append(m.rep.Conflicts, key+": "+err.Error())
			return nil
		}
		itemID = x.ID
	default:
		itemID = cur.ID
		same := cur.Title == title && cur.Description == desc && cur.Status == status && cur.Priority == prio && slices.Equal(cur.Labels, labels) &&
			eq(cur.MilestoneID, milestone) && eq(cur.AssigneeID, assignee) && eq(cur.DueDate, due) && cur.Type == typ
		if same {
			m.rep.Items.Unchanged++
		} else {
			m.rep.Items.Updated++
			if !m.imp.DryRun {
				in.Type = ""
				if cur.Type != typ {
					if _, err := m.tx.Exec(ctx, `UPDATE pm_items SET type=$2 WHERE id=$1`, cur.ID, typ); err != nil {
						return err
					}
				}
				if err := m.try(ctx, func(tx pgx.Tx) error {
					_, err := m.s.PM.UpdateItem(ctx, tx, m.tenant, m.cell, m.actor(), cur.ID, in)
					return err
				}); err != nil {
					m.rep.Items.Updated--
					m.rep.Conflicts = append(m.rep.Conflicts, key+": "+err.Error())
					return nil
				}
			}
		}
		if m.imp.DryRun {
			var have int
			if err := m.tx.QueryRow(ctx, `SELECT count(*) FROM pm_comments WHERE item_id=$1 AND ext_id IS NOT NULL`, cur.ID).Scan(&have); err != nil {
				return err
			}
			if n := len(is.Comments) - have; n > 0 {
				m.rep.Comments.Created += n
			}
			m.rep.Comments.Unchanged += min(have, len(is.Comments))
			return nil
		}
	}
	for _, c := range is.Comments {
		at, err := time.Parse(time.RFC3339, c.CreatedAt)
		if err != nil {
			at = time.Now().UTC()
		}
		added, err := m.s.PM.ImportComment(ctx, m.tx, m.tenant, m.cell, itemID, fmt.Sprintf("%s:comment:%d", sys, c.ID), "import:"+sys+"/"+c.Author, c.Body, at)
		if err != nil {
			return err
		}
		if cur != nil {
			if added {
				m.rep.Comments.Created++
			} else {
				m.rep.Comments.Unchanged++
			}
		}
	}
	return nil
}

func eq(a, b *string) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func slug(s string) string {
	s = strings.Trim(slugBad.ReplaceAllString(strings.ToLower(s), "-"), "-")
	if len(s) > 90 {
		s = strings.TrimRight(s[:90], "-")
	}
	return s
}

// page creates or updates the document for a wiki page, as a new version when it changed.
func (m *mapper) page(ctx context.Context, pg provider.WikiPage) error {
	sum := sha256.Sum256([]byte(pg.Title + "\x00" + pg.Body))
	digest := hex.EncodeToString(sum[:])
	local, prev, err := m.ref(ctx, "page", pg.Title)
	if err != nil {
		return err
	}
	v := pm.Viewer{Actor: m.actor(), Role: "admin"}
	title, body := strings.TrimSpace(pg.Title), pg.Body
	if title == "" {
		title = "Untitled"
	}
	if len(title) > 300 {
		title = clip.Text(title, 300)
	}
	note := "Imported from the " + m.imp.Repository + " wiki"
	if local != "" {
		if prev == digest {
			m.rep.Pages.Unchanged++
			return nil
		}
		m.rep.Pages.Updated++
		if m.imp.DryRun {
			return nil
		}
		d, err := m.s.PM.Doc(ctx, m.tx, v, local, 0)
		if err != nil {
			m.rep.Pages.Updated--
			m.rep.Conflicts = append(m.rep.Conflicts, "page "+pg.Title+": the imported document "+local+" is gone")
			return nil
		}
		if _, err := m.s.PM.UpdateDoc(ctx, m.tx, m.tenant, m.cell, v, local, pm.DocInput{Title: &title, Body: &body, ChangeNote: note, BaseVersion: d.Version}); err != nil {
			return err
		}
		return m.setRef(ctx, "page", pg.Title, local, digest)
	}
	sl := m.imp.Options.DocPrefix + "-" + slug(pg.Title)
	if slug(pg.Title) == "" {
		sl = m.imp.Options.DocPrefix + "-page-" + digest[:8]
	}
	if _, err := m.s.PM.Doc(ctx, m.tx, v, sl, 0); err == nil {
		m.rep.Conflicts = append(m.rep.Conflicts, "page "+pg.Title+": a document "+sl+" exists that this import did not create")
		return nil
	}
	m.rep.Pages.Created++
	if m.imp.DryRun {
		return nil
	}
	published := "published"
	if err := m.try(ctx, func(tx pgx.Tx) error {
		_, err := m.s.PM.CreateDoc(ctx, tx, m.tenant, m.cell, v, pm.DocInput{Slug: sl, Kind: "doc", Title: &title, Body: &body, Status: &published, ChangeNote: note})
		return err
	}); err != nil {
		m.rep.Pages.Created--
		m.rep.Conflicts = append(m.rep.Conflicts, "page "+pg.Title+": "+err.Error())
		return nil
	}
	return m.setRef(ctx, "page", pg.Title, sl, digest)
}
