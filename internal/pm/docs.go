package pm

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"gopkg.in/yaml.v3"

	"github.com/aetherion/aetherion/internal/platform/ids"
)

// ---- Knowledge center (CAP-PMC-004, CAP-TRF-005, CAP-TRF-006) ----

// Viewer is who is reading, for document access control.
type Viewer struct {
	Actor  string
	UserID string
	Role   string
}

func (v Viewer) privileged() bool { return v.Role == "owner" || v.Role == "admin" }

// Doc is a versioned document: a doc, runbook, ADR, procedure or postmortem.
type Doc struct {
	ID         string    `json:"id"`
	Slug       string    `json:"slug"`
	Kind       string    `json:"kind"`
	Title      string    `json:"title"`
	ServiceID  *string   `json:"service_id,omitempty"`
	Service    *string   `json:"service,omitempty"`
	Owner      string    `json:"owner"`
	Visibility string    `json:"visibility"`
	Allowed    []string  `json:"allowed"`
	Status     string    `json:"status"`
	Version    int       `json:"version"`
	Body       string    `json:"body,omitempty"`
	ReviewDue  *string   `json:"review_due,omitempty"`
	Stale      bool      `json:"review_overdue"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
	Snippet    string    `json:"snippet,omitempty"`
}

// DocInput creates or updates a document.
type DocInput struct {
	Slug       string    `json:"slug"`
	Kind       string    `json:"kind"`
	Title      *string   `json:"title"`
	ServiceID  *string   `json:"service_id"`
	Visibility *string   `json:"visibility"`
	Allowed    *[]string `json:"allowed"`
	Status     *string   `json:"status"`
	Body       *string   `json:"body"`
	ReviewDue  *string   `json:"review_due"`
	ChangeNote string    `json:"change_note"`
	// BaseVersion guards against lost updates: an update fails if the document moved on.
	BaseVersion int `json:"base_version"`
}

var (
	slugRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,99}$`)
	docKinds   = []string{"doc", "runbook", "adr", "procedure", "postmortem"}
	docStatus  = []string{"draft", "published", "archived"}
	allowedRe  = regexp.MustCompile(`^(role:(owner|admin|operator|developer|approver|viewer|auditor)|user:[0-9a-f-]{36})$`)
	docColumns = `d.id::text, d.slug, d.kind, d.title, d.service_id::text, s.name, d.owner, d.visibility, d.allowed, d.status, d.version, d.body,
		to_char(d.review_due,'YYYY-MM-DD'), COALESCE(d.review_due < current_date, false), d.created_at, d.updated_at`
)

func scanDoc(r pgx.Row) (*Doc, error) {
	var d Doc
	return &d, r.Scan(&d.ID, &d.Slug, &d.Kind, &d.Title, &d.ServiceID, &d.Service, &d.Owner, &d.Visibility, &d.Allowed, &d.Status, &d.Version, &d.Body,
		&d.ReviewDue, &d.Stale, &d.CreatedAt, &d.UpdatedAt)
}

// canRead applies document access control: org documents are visible to every member;
// restricted ones to their owner, admins and the listed roles and users.
func canRead(d *Doc, v Viewer) bool {
	if d.Visibility == "org" || v.privileged() || d.Owner == v.Actor {
		return true
	}
	return slices.Contains(d.Allowed, "role:"+v.Role) || (v.UserID != "" && slices.Contains(d.Allowed, "user:"+v.UserID))
}

func canWrite(d *Doc, v Viewer) bool { return canRead(d, v) }

// accessSQL is the same rule as canRead, for queries ($1 actor, $2 role, $3 user id, $4 privileged).
const accessSQL = `(d.visibility='org' OR $4 OR d.owner=$1 OR ('role:'||$2) = ANY(d.allowed) OR ($3<>'' AND ('user:'||$3) = ANY(d.allowed)))`

func validateDoc(in DocInput) error {
	if in.Kind != "" && !slices.Contains(docKinds, in.Kind) {
		return bad("kind must be one of %s", strings.Join(docKinds, ", "))
	}
	if in.Visibility != nil && *in.Visibility != "org" && *in.Visibility != "restricted" {
		return bad("visibility must be org or restricted")
	}
	if in.Status != nil && !slices.Contains(docStatus, *in.Status) {
		return bad("status must be one of %s", strings.Join(docStatus, ", "))
	}
	if in.Allowed != nil {
		for _, a := range *in.Allowed {
			if !allowedRe.MatchString(a) {
				return bad("allowed entries look like role:operator or user:<id>")
			}
		}
	}
	if in.Body != nil && len(*in.Body) > 1<<20 {
		return bad("documents are limited to 1 MiB")
	}
	if in.Title != nil && (strings.TrimSpace(*in.Title) == "" || len(*in.Title) > 300) {
		return bad("title must not be empty (at most 300 characters)")
	}
	return validDate(in.ReviewDue)
}

// CreateDoc creates a document at version 1.
func (s *Service) CreateDoc(ctx context.Context, tx pgx.Tx, tenantID, cellID string, v Viewer, in DocInput) (*Doc, error) {
	if !slugRe.MatchString(in.Slug) {
		return nil, bad("slug must be lowercase letters, digits and dashes")
	}
	if in.Kind == "" {
		in.Kind = "doc"
	}
	if in.Title == nil || in.Body == nil {
		return nil, bad("title and body are required")
	}
	if err := validateDoc(in); err != nil {
		return nil, err
	}
	vis, status, allowed := "org", "draft", []string{}
	if in.Visibility != nil {
		vis = *in.Visibility
	}
	if in.Status != nil {
		status = *in.Status
	}
	if in.Allowed != nil {
		allowed = *in.Allowed
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO pm_docs (id, tenant_id, cell_id, slug, kind, title, service_id, owner, visibility, allowed, status, body, review_due)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13::date)`, id, tenantID, cellID, in.Slug, in.Kind, strings.TrimSpace(*in.Title), nz(in.ServiceID),
		v.Actor, vis, allowed, status, *in.Body, nz(in.ReviewDue)); err != nil {
		if strings.Contains(err.Error(), "pm_docs_tenant_id_slug_key") {
			return nil, conflict("a document with this slug exists")
		}
		if strings.Contains(err.Error(), "foreign key") || strings.Contains(err.Error(), "invalid input syntax for type uuid") {
			return nil, bad("invalid service_id")
		}
		return nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO pm_doc_versions (tenant_id, cell_id, doc_id, version, title, body, author, change_note) VALUES ($1,$2,$3,1,$4,$5,$6,$7)`,
		tenantID, cellID, id, strings.TrimSpace(*in.Title), *in.Body, v.Actor, in.ChangeNote); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, v.Actor, "pm.doc.created", "doc:"+in.Slug, map[string]any{"kind": in.Kind, "visibility": vis}); err != nil {
		return nil, err
	}
	return s.Doc(ctx, tx, v, in.Slug, 0)
}

// Doc reads a document, optionally at an older version. Unreadable documents look missing.
func (s *Service) Doc(ctx context.Context, tx pgx.Tx, v Viewer, slug string, version int) (*Doc, error) {
	d, err := scanDoc(tx.QueryRow(ctx, `SELECT `+docColumns+` FROM pm_docs d LEFT JOIN ops_services s ON s.id=d.service_id WHERE d.slug=$1`, slug))
	if err == pgx.ErrNoRows || (err == nil && !canRead(d, v)) {
		return nil, notFound("document")
	}
	if err != nil {
		return nil, err
	}
	if version > 0 && version != d.Version {
		if err := tx.QueryRow(ctx, `SELECT title, body FROM pm_doc_versions WHERE doc_id=$1 AND version=$2`, d.ID, version).Scan(&d.Title, &d.Body); err != nil {
			return nil, notFound("document version")
		}
		d.Version = version
	}
	return d, nil
}

// UpdateDoc writes a new version. With base_version set, a concurrent edit is refused.
func (s *Service) UpdateDoc(ctx context.Context, tx pgx.Tx, tenantID, cellID string, v Viewer, slug string, in DocInput) (*Doc, error) {
	d, err := s.Doc(ctx, tx, v, slug, 0)
	if err != nil {
		return nil, err
	}
	if !canWrite(d, v) {
		return nil, notFound("document")
	}
	if err := validateDoc(in); err != nil {
		return nil, err
	}
	if in.BaseVersion > 0 && in.BaseVersion != d.Version {
		return nil, conflict("document is at version %d, not %d; reload and merge your changes", d.Version, in.BaseVersion)
	}
	if (in.Visibility != nil || in.Allowed != nil) && d.Owner != v.Actor && !v.privileged() {
		return nil, forbidden("only the owner or an admin can change who can read a document")
	}
	title, body := d.Title, d.Body
	if in.Title != nil {
		title = strings.TrimSpace(*in.Title)
	}
	if in.Body != nil {
		body = *in.Body
	}
	newVersion := d.Version
	if title != d.Title || body != d.Body {
		newVersion++
		if _, err := tx.Exec(ctx, `INSERT INTO pm_doc_versions (tenant_id, cell_id, doc_id, version, title, body, author, change_note) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
			tenantID, cellID, d.ID, newVersion, title, body, v.Actor, in.ChangeNote); err != nil {
			return nil, err
		}
	}
	vis, allowed, status, kind := d.Visibility, d.Allowed, d.Status, d.Kind
	if in.Visibility != nil {
		vis = *in.Visibility
	}
	if in.Allowed != nil {
		allowed = *in.Allowed
	}
	if in.Status != nil {
		status = *in.Status
	}
	if in.Kind != "" {
		kind = in.Kind
	}
	review := d.ReviewDue
	if in.ReviewDue != nil {
		review = nz(in.ReviewDue)
	}
	service := d.ServiceID
	if in.ServiceID != nil {
		service = nz(in.ServiceID)
	}
	if _, err := tx.Exec(ctx, `UPDATE pm_docs SET title=$2, body=$3, version=$4, visibility=$5, allowed=$6, status=$7, kind=$8, review_due=$9::date, service_id=$10::uuid, updated_at=now() WHERE id=$1`,
		d.ID, title, body, newVersion, vis, allowed, status, kind, review, service); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, v.Actor, "pm.doc.updated", "doc:"+slug, map[string]any{"version": newVersion, "visibility": vis, "status": status}); err != nil {
		return nil, err
	}
	return s.Doc(ctx, tx, v, slug, 0)
}

// DocVersions lists a document's versions.
func (s *Service) DocVersions(ctx context.Context, tx pgx.Tx, v Viewer, slug string) ([]map[string]any, error) {
	d, err := s.Doc(ctx, tx, v, slug, 0)
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT version, title, author, change_note, created_at, length(body) FROM pm_doc_versions WHERE doc_id=$1 ORDER BY version DESC`, d.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var ver, size int
		var title, author, note string
		var at time.Time
		if err := rows.Scan(&ver, &title, &author, &note, &at, &size); err != nil {
			return nil, err
		}
		out = append(out, map[string]any{"version": ver, "title": title, "author": author, "change_note": note, "created_at": at, "bytes": size})
	}
	return out, rows.Err()
}

// DocFilter filters the knowledge center.
type DocFilter struct {
	Kind, Status, ServiceID, Text string
	Stale                         bool
}

// Docs lists or searches documents the viewer can read; search ranks by full-text relevance.
func (s *Service) Docs(ctx context.Context, tx pgx.Tx, v Viewer, f DocFilter) ([]Doc, error) {
	rows, err := tx.Query(ctx, `SELECT `+docColumns+`, CASE WHEN $8<>'' THEN ts_headline('simple', d.body, plainto_tsquery('simple',$8), 'MaxWords=25,MinWords=10') ELSE '' END
		FROM pm_docs d LEFT JOIN ops_services s ON s.id=d.service_id
		WHERE `+accessSQL+` AND ($5='' OR d.kind=$5) AND ($6='' OR d.status=$6) AND ($7='' OR d.service_id::text=$7)
		AND ($8='' OR to_tsvector('simple', d.title||' '||d.body) @@ plainto_tsquery('simple',$8)) AND (NOT $9 OR d.review_due < current_date)
		ORDER BY CASE WHEN $8<>'' THEN ts_rank(to_tsvector('simple', d.title||' '||d.body), plainto_tsquery('simple',$8)) END DESC NULLS LAST, d.title LIMIT 200`,
		v.Actor, v.Role, v.UserID, v.privileged(), f.Kind, f.Status, f.ServiceID, f.Text, f.Stale)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Doc
	for rows.Next() {
		var d Doc
		if err := rows.Scan(&d.ID, &d.Slug, &d.Kind, &d.Title, &d.ServiceID, &d.Service, &d.Owner, &d.Visibility, &d.Allowed, &d.Status, &d.Version, &d.Body,
			&d.ReviewDue, &d.Stale, &d.CreatedAt, &d.UpdatedAt, &d.Snippet); err != nil {
			return nil, err
		}
		d.Body = ""
		out = append(out, d)
	}
	return out, rows.Err()
}

// ---- Docs platform integration (CAP-PMC-009, CAP-INT-084) ----

type frontMatter struct {
	Title   string `yaml:"title"`
	Kind    string `yaml:"kind,omitempty"`
	Status  string `yaml:"status,omitempty"`
	Slug    string `yaml:"slug,omitempty"`
	Version int    `yaml:"version,omitempty"`
	Owner   string `yaml:"owner,omitempty"`
}

// ExportMkDocs packs the published documents the viewer can read as an MkDocs project:
// mkdocs.yml with a navigation by kind, and one Markdown file per document with front matter.
func (s *Service) ExportMkDocs(ctx context.Context, tx pgx.Tx, v Viewer, siteName string) ([]byte, int, error) {
	list, err := s.Docs(ctx, tx, v, DocFilter{Status: "published"})
	if err != nil {
		return nil, 0, err
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	nav := map[string][]map[string]string{}
	for _, d := range list {
		full, err := s.Doc(ctx, tx, v, d.Slug, 0)
		if err != nil {
			return nil, 0, err
		}
		fm, _ := yaml.Marshal(frontMatter{Title: full.Title, Kind: full.Kind, Status: full.Status, Slug: full.Slug, Version: full.Version, Owner: full.Owner})
		path := full.Kind + "/" + full.Slug + ".md"
		w, err := zw.Create("docs/" + path)
		if err != nil {
			return nil, 0, err
		}
		fmt.Fprintf(w, "---\n%s---\n\n%s", fm, full.Body)
		nav[full.Kind] = append(nav[full.Kind], map[string]string{full.Title: path})
	}
	kinds := make([]string, 0, len(nav))
	for k := range nav {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	var navOut []map[string]any
	for _, k := range kinds {
		navOut = append(navOut, map[string]any{strings.ToUpper(k[:1]) + k[1:] + "s": nav[k]})
	}
	if siteName == "" {
		siteName = "Knowledge center"
	}
	cfg, _ := yaml.Marshal(map[string]any{"site_name": siteName, "nav": navOut})
	w, err := zw.Create("mkdocs.yml")
	if err != nil {
		return nil, 0, err
	}
	_, _ = w.Write(cfg)
	if err := zw.Close(); err != nil {
		return nil, 0, err
	}
	return buf.Bytes(), len(list), nil
}

// ImportFile is a Markdown file to import, as found in a docs repository.
type ImportFile struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}

// ImportMarkdown creates or updates documents from Markdown files (front matter optional; the
// slug defaults to the file name). Updates create new versions; nothing is deleted.
func (s *Service) ImportMarkdown(ctx context.Context, tx pgx.Tx, tenantID, cellID string, v Viewer, files []ImportFile) (map[string]int, error) {
	if len(files) == 0 || len(files) > 500 {
		return nil, bad("import 1 to 500 files at a time")
	}
	res := map[string]int{"created": 0, "updated": 0, "unchanged": 0}
	for _, f := range files {
		if !strings.HasSuffix(f.Path, ".md") {
			return nil, bad("%s: only .md files are imported", f.Path)
		}
		fm, body := parseFrontMatter(f.Content)
		base := f.Path[strings.LastIndex(f.Path, "/")+1:]
		slug := fm.Slug
		if slug == "" {
			slug = strings.ToLower(strings.TrimSuffix(base, ".md"))
			slug = regexp.MustCompile(`[^a-z0-9-]+`).ReplaceAllString(slug, "-")
			slug = strings.Trim(slug, "-")
		}
		title := fm.Title
		if title == "" {
			title = firstHeading(body, slug)
		}
		in := DocInput{Slug: slug, Kind: fm.Kind, Title: &title, Body: &body, ChangeNote: "imported from " + f.Path}
		if fm.Status != "" {
			in.Status = &fm.Status
		}
		cur, err := s.Doc(ctx, tx, v, slug, 0)
		switch {
		case err == nil:
			if cur.Title == title && cur.Body == body {
				res["unchanged"]++
				continue
			}
			if _, err := s.UpdateDoc(ctx, tx, tenantID, cellID, v, slug, in); err != nil {
				return nil, fmt.Errorf("%s: %w", f.Path, err)
			}
			res["updated"]++
		default:
			var pe *Error
			if !asErr(err, &pe) || pe.Code != 404 {
				return nil, err
			}
			if _, err := s.CreateDoc(ctx, tx, tenantID, cellID, v, in); err != nil {
				return nil, fmt.Errorf("%s: %w", f.Path, err)
			}
			res["created"]++
		}
	}
	return res, nil
}

func asErr(err error, target **Error) bool {
	e, ok := err.(*Error)
	if ok {
		*target = e
	}
	return ok
}

func parseFrontMatter(s string) (frontMatter, string) {
	var fm frontMatter
	if !strings.HasPrefix(s, "---\n") {
		return fm, s
	}
	end := strings.Index(s[4:], "\n---")
	if end < 0 {
		return fm, s
	}
	if yaml.Unmarshal([]byte(s[4:4+end]), &fm) != nil {
		return frontMatter{}, s
	}
	return fm, strings.TrimLeft(s[4+end+4:], "\n")
}

func firstHeading(body, fallback string) string {
	for _, l := range strings.Split(body, "\n") {
		if t, ok := strings.CutPrefix(strings.TrimSpace(l), "# "); ok {
			return strings.TrimSpace(t)
		}
	}
	return fallback
}
