// Package access runs access reviews (CAP-SEC-012) and offboarding (CAP-SEC-030): periodic
// recertification of who can do what, and a single audited procedure that removes a
// person's access and hands over what they own. Both leave an evidence bundle.
package access

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/evidence"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
	"github.com/aetherion/aetherion/internal/tenancy"
)

// Error is a typed failure.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

// Review is an access review campaign.
type Review struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Status      string     `json:"status"`
	CreatedBy   string     `json:"created_by"`
	CreatedAt   time.Time  `json:"created_at"`
	DueAt       *time.Time `json:"due_at,omitempty"`
	CompletedAt *time.Time `json:"completed_at,omitempty"`
	CompletedBy *string    `json:"completed_by,omitempty"`
	EvidenceID  *string    `json:"evidence_id,omitempty"`
	Total       int        `json:"total"`
	Decided     int        `json:"decided"`
	Revoke      int        `json:"revoke"`
	Items       []Item     `json:"items,omitempty"`
}

// Item is one grant under review.
type Item struct {
	ID          string     `json:"id"`
	SubjectKind string     `json:"subject_kind"`
	SubjectID   string     `json:"subject_id"`
	UserID      *string    `json:"user_id,omitempty"`
	Label       string     `json:"label"`
	Access      string     `json:"access"`
	LastUsedAt  *time.Time `json:"last_used_at,omitempty"`
	Decision    *string    `json:"decision,omitempty"`
	DecidedBy   *string    `json:"decided_by,omitempty"`
	DecidedAt   *time.Time `json:"decided_at,omitempty"`
	Note        string     `json:"note"`
	Applied     bool       `json:"applied"`
}

// Service runs reviews and offboarding.
type Service struct {
	Evidence *evidence.Service
}

// StartReview snapshots every member, active API token and service account of the tenant.
func (s *Service) StartReview(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor, name string, due *time.Time, requestID string) (*Review, error) {
	if name == "" || len(name) > 120 {
		return nil, &Error{400, "name must be 1-120 characters"}
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO access_reviews(id,tenant_id,cell_id,name,created_by,due_at) VALUES ($1,$2,$3,$4,$5,$6)`,
		id, tenantID, cellID, name, actor, due); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO access_review_items(id,tenant_id,cell_id,review_id,subject_kind,subject_id,user_id,label,access,last_used_at)
		SELECT gen_random_uuid(),$1::uuid,$2::text,$3::uuid, CASE WHEN u.kind='service' THEN 'service_account' ELSE 'member' END, u.id, u.id,
		       CASE WHEN u.kind='service' THEN u.display_name ELSE u.email END, 'role:'||m.role, u.last_login_at
		FROM memberships m JOIN users u ON u.id=m.user_id WHERE m.tenant_id=$1 AND NOT u.disabled
		UNION ALL
		SELECT gen_random_uuid(),$1::uuid,$2::text,$3::uuid,'api_token', t.id, t.user_id, t.name||' ('||u.email||')', 'scopes:'||array_to_string(t.scopes,','), t.last_used_at
		FROM api_tokens t JOIN users u ON u.id=t.user_id WHERE t.tenant_id=$1 AND t.revoked_at IS NULL AND t.expires_at > now()`,
		tenantID, cellID, id); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "access_review.start", Target: "access_review:" + id,
		Outcome: "success", RequestID: requestID, Payload: map[string]any{"name": name}}); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, id)
}

const reviewCols = `r.id,r.name,r.status,r.created_by,r.created_at,r.due_at,r.completed_at,r.completed_by,r.evidence_id::text,
	(SELECT count(*) FROM access_review_items i WHERE i.review_id=r.id),
	(SELECT count(*) FROM access_review_items i WHERE i.review_id=r.id AND i.decision IS NOT NULL),
	(SELECT count(*) FROM access_review_items i WHERE i.review_id=r.id AND i.decision='revoke')`

func scanReview(r pgx.Row) (*Review, error) {
	x := &Review{}
	err := r.Scan(&x.ID, &x.Name, &x.Status, &x.CreatedBy, &x.CreatedAt, &x.DueAt, &x.CompletedAt, &x.CompletedBy, &x.EvidenceID, &x.Total, &x.Decided, &x.Revoke)
	return x, err
}

// List returns reviews newest first.
func (s *Service) List(ctx context.Context, tx pgx.Tx, before string) ([]Review, error) {
	rows, err := tx.Query(ctx, `SELECT `+reviewCols+` FROM access_reviews r WHERE ($1='' OR (r.created_at,r.id) < (SELECT created_at,id FROM access_reviews WHERE id=nullif($1,'')::uuid)) ORDER BY r.created_at DESC, r.id DESC LIMIT 100`, before)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Review{}
	for rows.Next() {
		x, err := scanReview(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *x)
	}
	return out, rows.Err()
}

// Get returns a review with its items.
func (s *Service) Get(ctx context.Context, tx pgx.Tx, id string) (*Review, error) {
	x, err := scanReview(tx.QueryRow(ctx, `SELECT `+reviewCols+` FROM access_reviews r WHERE r.id=$1`, id))
	if err != nil {
		return nil, db.NotFound(err)
	}
	rows, err := tx.Query(ctx, `SELECT id,subject_kind,subject_id,user_id::text,label,access,last_used_at,decision,decided_by,decided_at,note,applied
		FROM access_review_items WHERE review_id=$1 ORDER BY subject_kind, label`, id)
	if err != nil {
		return nil, err
	}
	x.Items, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Item, error) {
		var i Item
		err := r.Scan(&i.ID, &i.SubjectKind, &i.SubjectID, &i.UserID, &i.Label, &i.Access, &i.LastUsedAt, &i.Decision, &i.DecidedBy, &i.DecidedAt, &i.Note, &i.Applied)
		return i, err
	})
	return x, err
}

// Decide records keep or revoke for one item. Nobody certifies their own access.
func (s *Service) Decide(ctx context.Context, tx pgx.Tx, reviewID, itemID, reviewerID, actor, decision, note string) (*Item, error) {
	if decision != "keep" && decision != "revoke" {
		return nil, &Error{400, "decision must be keep or revoke"}
	}
	var status string
	var userID *string
	if err := tx.QueryRow(ctx, `SELECT r.status, i.user_id::text FROM access_review_items i JOIN access_reviews r ON r.id=i.review_id
		WHERE i.id=$1 AND i.review_id=$2`, itemID, reviewID).Scan(&status, &userID); err != nil {
		return nil, db.NotFound(err)
	}
	if status != "open" {
		return nil, &Error{409, "the review is completed"}
	}
	if userID != nil && *userID == reviewerID {
		return nil, &Error{403, "you cannot review your own access"}
	}
	var owner *string
	if userID != nil {
		_ = tx.QueryRow(ctx, `SELECT service_owner_id::text FROM users WHERE id=$1`, *userID).Scan(&owner)
		if owner != nil && *owner == reviewerID {
			return nil, &Error{403, "you cannot review access of a service account you own"}
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE access_review_items SET decision=$2, decided_by=$3, decided_at=now(), note=$4 WHERE id=$1`,
		itemID, decision, actor, note); err != nil {
		return nil, err
	}
	var i Item
	err := tx.QueryRow(ctx, `SELECT id,subject_kind,subject_id,label,access,decision,decided_by,decided_at,note FROM access_review_items WHERE id=$1`, itemID).
		Scan(&i.ID, &i.SubjectKind, &i.SubjectID, &i.Label, &i.Access, &i.Decision, &i.DecidedBy, &i.DecidedAt, &i.Note)
	return &i, err
}

// Complete applies revocations and closes the review with an evidence bundle. Every item
// must be decided first.
func (s *Service) Complete(ctx context.Context, tx pgx.Tx, tenantID, cellID, reviewID, actor, requestID string) (*Review, error) {
	r, err := s.Get(ctx, tx, reviewID)
	if err != nil {
		return nil, err
	}
	if r.Status != "open" {
		return nil, &Error{409, "the review is already completed"}
	}
	if r.Decided < r.Total {
		return nil, &Error{409, fmt.Sprintf("%d of %d items are undecided", r.Total-r.Decided, r.Total)}
	}
	applied := []map[string]any{}
	for _, it := range r.Items {
		if it.Decision == nil || *it.Decision != "revoke" {
			continue
		}
		var err error
		switch it.SubjectKind {
		case "api_token":
			_, err = tx.Exec(ctx, `UPDATE api_tokens SET revoked_at=now() WHERE id=$1 AND revoked_at IS NULL`, it.SubjectID)
		case "member", "service_account":
			if _, rerr := tenancy.RemoveMember(ctx, tx, tenantID, it.SubjectID); rerr != nil && !errors.Is(rerr, db.ErrNotFound) {
				var te *tenancy.Error
				if errors.As(rerr, &te) {
					return nil, &Error{te.Code, te.Msg + " (" + it.Label + ")"}
				}
				return nil, rerr
			}
			_, err = tx.Exec(ctx, `UPDATE api_tokens SET revoked_at=now() WHERE tenant_id=$1 AND user_id=$2 AND revoked_at IS NULL`, tenantID, it.SubjectID)
		}
		if err != nil {
			return nil, err
		}
		if _, err := tx.Exec(ctx, `UPDATE access_review_items SET applied=true WHERE id=$1`, it.ID); err != nil {
			return nil, err
		}
		applied = append(applied, map[string]any{"kind": it.SubjectKind, "label": it.Label, "access": it.Access, "decided_by": it.DecidedBy, "note": it.Note})
	}
	r, _ = s.Get(ctx, tx, reviewID)
	items := []evidence.BundleItem{}
	for name, v := range map[string]any{"review": map[string]any{"id": r.ID, "name": r.Name, "created_by": r.CreatedBy, "created_at": r.CreatedAt, "due_at": r.DueAt},
		"decisions": r.Items, "revocations_applied": applied} {
		if it, err := evidence.NewItem(name, v); err == nil {
			items = append(items, it)
		}
	}
	ev, err := s.Evidence.Save(ctx, tx, tenantID, cellID, &evidence.Bundle{Subject: "access_review:" + reviewID, Kind: "access_review", CreatedAt: time.Now().UTC(),
		Items: items, Summary: map[string]any{"total": r.Total, "revoked": len(applied), "completed_by": actor}})
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE access_reviews SET status='completed', completed_at=now(), completed_by=$2, evidence_id=$3 WHERE id=$1`, reviewID, actor, ev.ID); err != nil {
		return nil, err
	}
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "access_review.complete", Target: "access_review:" + reviewID,
		Outcome: "success", RequestID: requestID, Payload: map[string]any{"revoked": len(applied), "evidence_id": ev.ID}}); err != nil {
		return nil, err
	}
	return s.Get(ctx, tx, reviewID)
}

// OffboardResult reports what offboarding changed.
type OffboardResult struct {
	UserID          string         `json:"user_id"`
	Email           string         `json:"email"`
	TransferredTo   string         `json:"transferred_to"`
	PreviousRole    string         `json:"previous_role"`
	TokensRevoked   int            `json:"tokens_revoked"`
	Reassigned      map[string]int `json:"reassigned"`
	EvidenceID      string         `json:"evidence_id"`
	SessionsRevoked bool           `json:"sessions_revoked"`
}

// Offboard removes a person from the organisation in one transaction (CAP-SEC-030): their
// tokens in this organisation are revoked, their membership and project memberships removed,
// and everything they own here (entities, projects, service accounts, environments,
// resources) is handed to transferTo. Sessions are revoked by the caller (they are global).
func (s *Service) Offboard(ctx context.Context, tx pgx.Tx, tenantID, cellID, userID, transferTo, actor, reason, requestID string) (*OffboardResult, error) {
	if userID == transferTo {
		return nil, &Error{400, "ownership must go to someone else"}
	}
	res := &OffboardResult{UserID: userID, Reassigned: map[string]int{}}
	var toEmail string
	if err := tx.QueryRow(ctx, `SELECT u.email FROM memberships m JOIN users u ON u.id=m.user_id WHERE m.tenant_id=$1 AND m.user_id=$2 AND u.kind='human' AND NOT u.disabled`,
		tenantID, transferTo).Scan(&toEmail); err != nil {
		return nil, &Error{400, "transfer_to must be an active human member of the organisation"}
	}
	if err := tx.QueryRow(ctx, `SELECT email FROM users WHERE id=$1`, userID).Scan(&res.Email); err != nil {
		return nil, db.NotFound(err)
	}
	res.TransferredTo = toEmail
	role, err := tenancy.RemoveMember(ctx, tx, tenantID, userID)
	if err != nil {
		var te *tenancy.Error
		if errors.As(err, &te) {
			return nil, &Error{te.Code, te.Msg}
		}
		return nil, err
	}
	res.PreviousRole = role
	tag, err := tx.Exec(ctx, `UPDATE api_tokens SET revoked_at=now() WHERE tenant_id=$1 AND user_id=$2 AND revoked_at IS NULL`, tenantID, userID)
	if err != nil {
		return nil, err
	}
	res.TokensRevoked = int(tag.RowsAffected())
	from, to := "user:"+res.Email, "user:"+toEmail
	for name, sql := range map[string]string{
		"entities":         `UPDATE entities SET owner_ref=$2 WHERE owner_ref=$1`,
		"projects":         `UPDATE projects SET owner_ref=$2 WHERE owner_ref=$1`,
		"environments":     `UPDATE environments SET owner=$2 WHERE owner=$1`,
		"resource_contact": `UPDATE resources SET owner_contact=substr($2,6) WHERE owner_contact IN ($1, substr($1,6))`,
	} {
		tag, err := tx.Exec(ctx, sql, from, to)
		if err != nil {
			return nil, fmt.Errorf("reassign %s: %w", name, err)
		}
		res.Reassigned[name] = int(tag.RowsAffected())
	}
	tag, err = tx.Exec(ctx, `UPDATE users SET service_owner_id=$3 WHERE kind='service' AND service_tenant_id=$1 AND service_owner_id=$2`, tenantID, userID, transferTo)
	if err != nil {
		return nil, err
	}
	res.Reassigned["service_accounts"] = int(tag.RowsAffected())
	items := []evidence.BundleItem{}
	if it, err := evidence.NewItem("offboarding", map[string]any{"result": res, "reason": reason, "actor": actor}); err == nil {
		items = append(items, it)
	}
	ev, err := s.Evidence.Save(ctx, tx, tenantID, cellID, &evidence.Bundle{Subject: "user:" + userID, Kind: "offboarding", CreatedAt: time.Now().UTC(), Items: items,
		Summary: map[string]any{"email": res.Email, "transferred_to": toEmail, "tokens_revoked": res.TokensRevoked}})
	if err != nil {
		return nil, err
	}
	res.EvidenceID = ev.ID
	if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "member.offboard", Target: "user:" + userID,
		Outcome: "success", RequestID: requestID, Payload: map[string]any{"email": res.Email, "transferred_to": toEmail, "reason": reason, "reassigned": res.Reassigned, "evidence_id": ev.ID}}); err != nil {
		return nil, err
	}
	return res, nil
}
