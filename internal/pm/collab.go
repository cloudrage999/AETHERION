package pm

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/platform/ids"
)

// notify writes inbox notifications for members (CAP-PMC-006).
func (s *Service) notify(ctx context.Context, tx pgx.Tx, tenantID, cellID string, userIDs []string, kind, title, body, link string) error {
	for _, u := range userIDs {
		if _, err := tx.Exec(ctx, `INSERT INTO notifications (id, tenant_id, cell_id, user_id, kind, title, body, link, event_id) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
			ON CONFLICT (user_id, event_id, kind) DO NOTHING`, ids.New(), tenantID, cellID, u, kind, title, body, link, ids.New()); err != nil {
			return err
		}
	}
	return nil
}

// ---- Comments, mentions and decision logs (CAP-PMC-006) ----

// Comment is a comment or a recorded decision on an item.
type Comment struct {
	ID        string     `json:"id"`
	Kind      string     `json:"kind"`
	Author    string     `json:"author"`
	Body      string     `json:"body"`
	Mentions  []string   `json:"mentions"`
	CreatedAt time.Time  `json:"created_at"`
	EditedAt  *time.Time `json:"edited_at,omitempty"`
}

var mentionRe = regexp.MustCompile(`(?:^|[\s(])@([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})`)

// resolveMentions maps @email mentions to member user ids; unknown addresses are ignored.
func resolveMentions(ctx context.Context, tx pgx.Tx, body string) ([]string, error) {
	var emails []string
	for _, m := range mentionRe.FindAllStringSubmatch(body, 20) {
		emails = append(emails, strings.ToLower(m[1]))
	}
	if len(emails) == 0 {
		return []string{}, nil
	}
	rows, err := tx.Query(ctx, `SELECT u.id::text FROM users u JOIN memberships m ON m.user_id=u.id WHERE lower(u.email) = ANY($1) ORDER BY u.id`, emails)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// AddComment adds a comment (kind "comment") or a decision (kind "decision"); mentioned members
// and the assignee are notified.
func (s *Service) AddComment(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, userID, ref, kind, body string) (*Comment, error) {
	it, err := s.Item(ctx, tx, ref)
	if err != nil {
		return nil, err
	}
	if kind == "" {
		kind = "comment"
	}
	if kind != "comment" && kind != "decision" {
		return nil, bad("kind must be comment or decision")
	}
	body = strings.TrimSpace(body)
	if body == "" || len(body) > 20000 {
		return nil, bad("body is required (at most 20000 characters)")
	}
	mentions, err := resolveMentions(ctx, tx, body)
	if err != nil {
		return nil, err
	}
	c := &Comment{ID: ids.New(), Kind: kind, Author: actor, Body: body, Mentions: mentions}
	if err := tx.QueryRow(ctx, `INSERT INTO pm_comments (id, tenant_id, cell_id, item_id, kind, author, body, mentions) VALUES ($1,$2,$3,$4,$5,$6,$7,$8::uuid[]) RETURNING created_at`,
		c.ID, tenantID, cellID, it.ID, kind, actor, body, mentions).Scan(&c.CreatedAt); err != nil {
		return nil, err
	}
	if err := s.activity(ctx, tx, tenantID, cellID, it.ID, actor, kind+"_added", map[string]any{"comment_id": c.ID, "mentions": len(mentions)}); err != nil {
		return nil, err
	}
	notifyIDs := slices.Clone(mentions)
	if it.AssigneeID != nil && !slices.Contains(notifyIDs, *it.AssigneeID) {
		notifyIDs = append(notifyIDs, *it.AssigneeID)
	}
	notifyIDs = slices.DeleteFunc(notifyIDs, func(u string) bool { return u == userID })
	title := it.Key + ": new " + kind
	if len(mentions) > 0 {
		title = it.Key + ": you were mentioned"
	}
	if err := s.notify(ctx, tx, tenantID, cellID, notifyIDs, "pm."+kind, title, truncate(body, 200), "/work/"+it.Key); err != nil {
		return nil, err
	}
	if kind == "decision" {
		if err := s.audit(ctx, tx, tenantID, cellID, actor, "pm.decision.recorded", "item:"+it.Key, map[string]any{"comment_id": c.ID}); err != nil {
			return nil, err
		}
	}
	return c, nil
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

// Comments lists an item's comments and decisions, oldest first.
func (s *Service) Comments(ctx context.Context, tx pgx.Tx, ref, kind string) ([]Comment, error) {
	it, err := s.Item(ctx, tx, ref)
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT id::text, kind, author, body, mentions::text[], created_at, edited_at FROM pm_comments WHERE item_id=$1 AND ($2='' OR kind=$2) ORDER BY created_at`, it.ID, kind)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Comment, error) {
		var c Comment
		return c, r.Scan(&c.ID, &c.Kind, &c.Author, &c.Body, &c.Mentions, &c.CreatedAt, &c.EditedAt)
	})
}

// EditComment lets an author edit their own comment; decisions are immutable.
func (s *Service) EditComment(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, id, body string) (*Comment, error) {
	if !ids.Valid(id) {
		return nil, notFound("comment")
	}
	var c Comment
	var itemID string
	if err := tx.QueryRow(ctx, `SELECT id::text, item_id::text, kind, author FROM pm_comments WHERE id=$1`, id).Scan(&c.ID, &itemID, &c.Kind, &c.Author); err != nil {
		return nil, notFound("comment")
	}
	if c.Author != actor {
		return nil, forbidden("only the author can edit a comment")
	}
	if c.Kind == "decision" {
		return nil, conflict("decisions are immutable; record a new decision instead")
	}
	body = strings.TrimSpace(body)
	if body == "" {
		return nil, bad("body is required")
	}
	mentions, err := resolveMentions(ctx, tx, body)
	if err != nil {
		return nil, err
	}
	if err := tx.QueryRow(ctx, `UPDATE pm_comments SET body=$2, mentions=$3::uuid[], edited_at=now() WHERE id=$1 RETURNING body, created_at, edited_at`, id, body, mentions).
		Scan(&c.Body, &c.CreatedAt, &c.EditedAt); err != nil {
		return nil, err
	}
	c.Mentions = mentions
	return &c, s.activity(ctx, tx, tenantID, cellID, itemID, actor, "comment_edited", map[string]any{"comment_id": id})
}

// Decisions is the organization-wide decision log, newest first.
func (s *Service) Decisions(ctx context.Context, tx pgx.Tx, before string, limit int) ([]map[string]any, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := tx.Query(ctx, `SELECT c.id::text, i.key, i.title, c.author, c.body, c.created_at FROM pm_comments c JOIN pm_items i ON i.id=c.item_id
		WHERE c.kind='decision' AND ($2='' OR (c.created_at,c.id) < (SELECT created_at,id FROM pm_comments WHERE id=nullif($2,'')::uuid)) ORDER BY c.created_at DESC, c.id DESC LIMIT $1`, limit, before)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id, key, title, author, body string
		var at time.Time
		if err := rows.Scan(&id, &key, &title, &author, &body, &at); err != nil {
			return nil, err
		}
		out = append(out, map[string]any{"id": id, "item": key, "item_title": title, "author": author, "decision": body, "created_at": at})
	}
	return out, rows.Err()
}

// Activity is an item's history.
func (s *Service) Activity(ctx context.Context, tx pgx.Tx, ref string) ([]map[string]any, error) {
	it, err := s.Item(ctx, tx, ref)
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT actor, action, detail, created_at FROM pm_activity WHERE item_id=$1 ORDER BY created_at, id`, it.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var actor, action string
		var detail map[string]any
		var at time.Time
		if err := rows.Scan(&actor, &action, &detail, &at); err != nil {
			return nil, err
		}
		out = append(out, map[string]any{"actor": actor, "action": action, "detail": detail, "at": at})
	}
	return out, rows.Err()
}

// ---- Approvals and attachments (CAP-PMC-003) ----

// Approval is a sign-off request on an item.
type Approval struct {
	ID          string     `json:"id"`
	ItemKey     string     `json:"item"`
	RequestedBy string     `json:"requested_by"`
	ApproverID  string     `json:"approver_id"`
	Approver    string     `json:"approver"`
	Status      string     `json:"status"`
	Note        string     `json:"note"`
	CreatedAt   time.Time  `json:"created_at"`
	DecidedAt   *time.Time `json:"decided_at,omitempty"`
}

const approvalSelect = `SELECT a.id::text, i.key, a.requested_by, a.approver_id::text, u.display_name, a.status, a.note, a.created_at, a.decided_at
	FROM pm_approvals a JOIN pm_items i ON i.id=a.item_id JOIN users u ON u.id=a.approver_id`

func scanApproval(r pgx.Row) (Approval, error) {
	var a Approval
	return a, r.Scan(&a.ID, &a.ItemKey, &a.RequestedBy, &a.ApproverID, &a.Approver, &a.Status, &a.Note, &a.CreatedAt, &a.DecidedAt)
}

// RequestApproval asks a member to approve an item; requesting yourself is refused.
func (s *Service) RequestApproval(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, userID, ref, approverID, note string) (*Approval, error) {
	it, err := s.Item(ctx, tx, ref)
	if err != nil {
		return nil, err
	}
	if !ids.Valid(approverID) {
		return nil, bad("approver_id is required")
	}
	if approverID == userID {
		return nil, bad("you cannot approve your own request")
	}
	var member bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM memberships WHERE user_id=$1)`, approverID).Scan(&member); err != nil {
		return nil, err
	}
	if !member {
		return nil, bad("approver is not a member of this organization")
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO pm_approvals (id, tenant_id, cell_id, item_id, requested_by, approver_id, note) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		id, tenantID, cellID, it.ID, actor, approverID, note); err != nil {
		return nil, err
	}
	if err := s.activity(ctx, tx, tenantID, cellID, it.ID, actor, "approval_requested", map[string]any{"approval_id": id, "approver_id": approverID}); err != nil {
		return nil, err
	}
	if err := s.notify(ctx, tx, tenantID, cellID, []string{approverID}, "pm.approval", it.Key+": approval requested", truncate(note, 200), "/work/"+it.Key); err != nil {
		return nil, err
	}
	a, err := scanApproval(tx.QueryRow(ctx, approvalSelect+` WHERE a.id=$1`, id))
	return &a, err
}

// DecideApproval records the approver's decision; only the named approver can decide.
func (s *Service) DecideApproval(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, userID, id, decision, note string) (*Approval, error) {
	if !ids.Valid(id) {
		return nil, notFound("approval")
	}
	a, err := scanApproval(tx.QueryRow(ctx, approvalSelect+` WHERE a.id=$1`, id))
	if err == pgx.ErrNoRows {
		return nil, notFound("approval")
	}
	if err != nil {
		return nil, err
	}
	if a.Status != "pending" {
		return nil, conflict("approval is %s", a.Status)
	}
	if decision != "approved" && decision != "rejected" && decision != "withdrawn" {
		return nil, bad("decision must be approved, rejected or withdrawn")
	}
	if decision == "withdrawn" && a.RequestedBy != actor {
		return nil, forbidden("only the requester can withdraw")
	}
	if decision != "withdrawn" && a.ApproverID != userID {
		return nil, forbidden("only the named approver can decide")
	}
	if _, err := tx.Exec(ctx, `UPDATE pm_approvals SET status=$2, note=CASE WHEN $3='' THEN note ELSE $3 END, decided_at=now() WHERE id=$1`, id, decision, note); err != nil {
		return nil, err
	}
	it, err := s.Item(ctx, tx, a.ItemKey)
	if err != nil {
		return nil, err
	}
	if err := s.activity(ctx, tx, tenantID, cellID, it.ID, actor, "approval_"+decision, map[string]any{"approval_id": id}); err != nil {
		return nil, err
	}
	if err := s.audit(ctx, tx, tenantID, cellID, actor, "pm.approval."+decision, "item:"+it.Key, map[string]any{"approval_id": id}); err != nil {
		return nil, err
	}
	out, err := scanApproval(tx.QueryRow(ctx, approvalSelect+` WHERE a.id=$1`, id))
	return &out, err
}

// Approvals lists approvals, optionally only those waiting on a user.
func (s *Service) Approvals(ctx context.Context, tx pgx.Tx, ref, approverID, status string) ([]Approval, error) {
	itemID := ""
	if ref != "" {
		it, err := s.Item(ctx, tx, ref)
		if err != nil {
			return nil, err
		}
		itemID = it.ID
	}
	rows, err := tx.Query(ctx, approvalSelect+` WHERE ($1='' OR a.item_id::text=$1) AND ($2='' OR a.approver_id::text=$2) AND ($3='' OR a.status=$3) ORDER BY a.created_at DESC`,
		itemID, approverID, status)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Approval, error) { return scanApproval(r) })
}

// Attachment is a file attached to an item.
type Attachment struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	ContentType string    `json:"content_type"`
	SizeBytes   int       `json:"size_bytes"`
	SHA256      string    `json:"sha256"`
	UploadedBy  string    `json:"uploaded_by"`
	CreatedAt   time.Time `json:"created_at"`
}

// MaxAttachment is the largest attachment accepted.
const MaxAttachment = 10 << 20

var blockedTypes = []string{"text/html", "application/xhtml+xml", "image/svg+xml", "application/javascript", "text/javascript"}

// Attach stores a file on an item. Active content types are stored as octet streams so they are
// never rendered by the browser.
func (s *Service) Attach(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, ref, name, contentType string, data []byte) (*Attachment, error) {
	it, err := s.Item(ctx, tx, ref)
	if err != nil {
		return nil, err
	}
	name = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(name, "/", "_"), "\\", "_"))
	if name == "" || len(name) > 200 {
		return nil, bad("a file name is required (at most 200 characters)")
	}
	if len(data) == 0 || len(data) > MaxAttachment {
		return nil, bad("attachments must be 1 byte to 10 MiB")
	}
	if contentType == "" {
		contentType = http.DetectContentType(data)
	}
	contentType = strings.ToLower(strings.TrimSpace(strings.Split(contentType, ";")[0]))
	if slices.Contains(blockedTypes, contentType) {
		contentType = "application/octet-stream"
	}
	sum := sha256.Sum256(data)
	a := &Attachment{ID: ids.New(), Name: name, ContentType: contentType, SizeBytes: len(data), SHA256: hex.EncodeToString(sum[:]), UploadedBy: actor}
	if err := tx.QueryRow(ctx, `INSERT INTO pm_attachments (id, tenant_id, cell_id, item_id, name, content_type, size_bytes, sha256, data, uploaded_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING created_at`, a.ID, tenantID, cellID, it.ID, a.Name, a.ContentType, a.SizeBytes, a.SHA256, data, actor).Scan(&a.CreatedAt); err != nil {
		return nil, err
	}
	return a, s.activity(ctx, tx, tenantID, cellID, it.ID, actor, "attachment_added", map[string]any{"name": name, "sha256": a.SHA256, "size": len(data)})
}

// Attachments lists an item's attachments.
func (s *Service) Attachments(ctx context.Context, tx pgx.Tx, ref string) ([]Attachment, error) {
	it, err := s.Item(ctx, tx, ref)
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT id::text, name, content_type, size_bytes, sha256, uploaded_by, created_at FROM pm_attachments WHERE item_id=$1 ORDER BY created_at`, it.ID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Attachment, error) {
		var a Attachment
		return a, r.Scan(&a.ID, &a.Name, &a.ContentType, &a.SizeBytes, &a.SHA256, &a.UploadedBy, &a.CreatedAt)
	})
}

// Download returns an attachment's metadata and bytes.
func (s *Service) Download(ctx context.Context, tx pgx.Tx, id string) (*Attachment, []byte, error) {
	if !ids.Valid(id) {
		return nil, nil, notFound("attachment")
	}
	var a Attachment
	var data []byte
	err := tx.QueryRow(ctx, `SELECT id::text, name, content_type, size_bytes, sha256, uploaded_by, created_at, data FROM pm_attachments WHERE id=$1`, id).
		Scan(&a.ID, &a.Name, &a.ContentType, &a.SizeBytes, &a.SHA256, &a.UploadedBy, &a.CreatedAt, &data)
	if err == pgx.ErrNoRows {
		return nil, nil, notFound("attachment")
	}
	return &a, data, err
}

// ---- Traceability (CAP-PMC-005) ----

// LinkKinds are the things an item can be linked to.
var LinkKinds = []string{"commit", "pull_request", "pipeline_run", "build", "artifact", "release", "deployment", "incident", "resource", "entity", "change", "api", "doc", "url"}

// Link is a traceability link.
type Link struct {
	ID        string    `json:"id"`
	Kind      string    `json:"kind"`
	Ref       string    `json:"ref"`
	Title     string    `json:"title"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
}

// AddLink links an item to a commit, build, artifact, deployment, incident, resource and so on.
func (s *Service) AddLink(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, ref string, in Link) (*Link, error) {
	it, err := s.Item(ctx, tx, ref)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(LinkKinds, in.Kind) {
		return nil, bad("kind must be one of %s", strings.Join(LinkKinds, ", "))
	}
	in.Ref = strings.TrimSpace(in.Ref)
	if in.Ref == "" || len(in.Ref) > 500 {
		return nil, bad("ref is required")
	}
	if in.Kind == "url" && !strings.HasPrefix(in.Ref, "https://") && !strings.HasPrefix(in.Ref, "http://") {
		return nil, bad("url links must be http(s)")
	}
	in.ID, in.CreatedBy = ids.New(), actor
	if err := tx.QueryRow(ctx, `INSERT INTO pm_links (id, tenant_id, cell_id, item_id, kind, ref, title, created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
		ON CONFLICT (item_id, kind, ref) DO UPDATE SET title=EXCLUDED.title RETURNING id::text, created_at`, in.ID, tenantID, cellID, it.ID, in.Kind, in.Ref, in.Title, actor).
		Scan(&in.ID, &in.CreatedAt); err != nil {
		return nil, err
	}
	return &in, s.activity(ctx, tx, tenantID, cellID, it.ID, actor, "link_added", map[string]any{"kind": in.Kind, "ref": in.Ref})
}

// Trace combines explicit links with the commit-to-deployment trace of the item's key.
func (s *Service) Trace(ctx context.Context, tx pgx.Tx, ref string) (map[string]any, error) {
	it, err := s.Item(ctx, tx, ref)
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT id::text, kind, ref, title, created_by, created_at FROM pm_links WHERE item_id=$1 ORDER BY kind, created_at`, it.ID)
	if err != nil {
		return nil, err
	}
	links, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Link, error) {
		var l Link
		return l, r.Scan(&l.ID, &l.Kind, &l.Ref, &l.Title, &l.CreatedBy, &l.CreatedAt)
	})
	if err != nil {
		return nil, err
	}
	if links == nil {
		links = []Link{}
	}
	out := map[string]any{"item": it.Key, "links": links}
	if s.DevPortal != nil {
		tr, err := s.DevPortal.TraceIssue(ctx, tx, it.Key, "")
		if err != nil {
			return nil, err
		}
		out["delivery"] = tr
	}
	return out, nil
}
