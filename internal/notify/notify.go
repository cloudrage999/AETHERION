// Package notify turns domain events into per-person notifications and serves the
// organisation activity feed (CAP-CMD-003). It is a durable outbox consumer: delivery is
// at-least-once and notification rows are unique per (user, event, kind).
package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/events"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
)

// Notification is one item in a person's inbox.
type Notification struct {
	ID        string     `json:"id"`
	Kind      string     `json:"kind"`
	Title     string     `json:"title"`
	Body      string     `json:"body"`
	Link      string     `json:"link"`
	CreatedAt time.Time  `json:"created_at"`
	ReadAt    *time.Time `json:"read_at,omitempty"`
}

// Service generates and serves notifications.
type Service struct{ DB *db.DB }

var terminal = []string{"succeeded", "verification_failed", "inconclusive", "failed", "policy_denied", "rejected", "cancelled", "partially_applied"}

// Register subscribes the consumer.
func (s *Service) Register(d *events.Dispatcher) {
	d.Subscribe("notifications", "", s.handle)
}

func (s *Service) handle(ctx context.Context, e events.Event) error {
	var p map[string]any
	if err := json.Unmarshal(e.Payload, &p); err != nil {
		return nil // malformed payloads are not retried forever
	}
	str := func(k string) string { v, _ := p[k].(string); return v }
	return s.DB.InTenant(ctx, e.TenantID, func(tx pgx.Tx) error {
		add := func(users []string, kind, title, body, link string) error {
			for _, u := range users {
				if _, err := tx.Exec(ctx, `INSERT INTO notifications(id,tenant_id,cell_id,user_id,kind,title,body,link,event_id)
					VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT (user_id,event_id,kind) DO NOTHING`,
					ids.New(), e.TenantID, e.CellID, u, kind, title, body, link, e.ID); err != nil {
					return err
				}
			}
			return nil
		}
		switch e.Type {
		case "change.status_changed":
			id, to := str("change_id"), str("to")
			var title, requester string
			if err := tx.QueryRow(ctx, `SELECT title, requested_by::text FROM change_requests WHERE id=$1`, id).Scan(&title, &requester); err != nil {
				return nil
			}
			link := "changes/" + id
			if to == "awaiting_approval" {
				approvers, err := withPermission(ctx, tx, authz.ChangeApprove)
				if err != nil {
					return err
				}
				// Whoever stands in for an approver is asked too, except for the approver's own requests.
				rows, err := tx.Query(ctx, `SELECT to_user::text FROM approval_stand_ins WHERE ended_at IS NULL AND starts_at<=now() AND ends_at>now() AND $1=ANY(permissions)
					AND from_user::text=ANY($2) AND from_user::text<>$3 AND to_user::text<>ALL($2)`, authz.ChangeApprove, approvers, requester)
				if err != nil {
					return err
				}
				places, err := pgx.CollectRows(rows, pgx.RowTo[string])
				if err != nil {
					return err
				}
				approvers = append(approvers, places...)
				approvers = slices.DeleteFunc(approvers, func(u string) bool { return u == requester })
				return add(approvers, "approval_requested", "Approval requested: "+title, "A change is waiting for an approver other than its requester.", link)
			}
			if slices.Contains(terminal, to) {
				return add([]string{requester}, "change_finished", fmt.Sprintf("Change %s: %s", to, title), str("note"), link)
			}
		case "stand_in.created":
			until := str("ends_at")
			if t, err := time.Parse(time.RFC3339, until); err == nil {
				until = t.UTC().Format("2006-01-02 15:04 MST")
			}
			return add([]string{str("to_user")}, "stand_in", str("from")+" named you to decide in their place", "Until "+until+" you can approve what they could, except what they asked for themselves.", "governance")
		case "emergency_access.requested", "emergency_access.started":
			admins, err := withPermission(ctx, tx, authz.MembersManage)
			if err != nil {
				return err
			}
			admins = slices.DeleteFunc(admins, func(u string) bool { return u == str("user_id") })
			minutes, _ := p["minutes"].(float64)
			what, kind := "asks for emergency access", "emergency_requested"
			if e.Type == "emergency_access.started" {
				what, kind = "is using emergency access", "emergency_started"
			}
			return add(admins, kind, fmt.Sprintf("%s %s", strings.TrimPrefix(str("user"), "user:"), what), fmt.Sprintf("As %s for %.0f minutes: %s", str("role"), minutes, str("reason")), "governance")
		case "emergency_access.decided":
			title := "Your request for emergency access was denied"
			if ok, _ := p["approved"].(bool); ok {
				title = "You have emergency access now"
			}
			return add([]string{str("user_id")}, "emergency_decided", title, "", "governance")
		case "environment.status_changed":
			id, to := str("environment_id"), str("to")
			if to != "ready" && to != "failed" && to != "torn_down" && to != "expired" {
				return nil
			}
			var name, owner string
			if err := tx.QueryRow(ctx, `SELECT name, created_by::text FROM environments WHERE id=$1`, id).Scan(&name, &owner); err != nil {
				return nil
			}
			return add([]string{owner}, "environment_"+to, fmt.Sprintf("Environment %s is %s", name, to), str("note"), "environments/"+id)
		case "resource.allocation_decided":
			id := str("allocation_id")
			var requester *string
			var resource string
			if err := tx.QueryRow(ctx, `SELECT a.requested_by::text, r.name FROM resource_allocations a JOIN resources r ON r.id=a.resource_id WHERE a.id=$1`, id).Scan(&requester, &resource); err != nil || requester == nil {
				return nil
			}
			return add([]string{*requester}, "allocation_"+str("status"), fmt.Sprintf("Allocation of %s: %s", resource, str("status")), "", "resources")
		case "budget.threshold_crossed":
			var owner *string
			_ = tx.QueryRow(ctx, `SELECT owner_id::text FROM budgets WHERE id=$1`, str("budget_id")).Scan(&owner)
			admins, err := withPermission(ctx, tx, authz.OrgAdmin)
			if err != nil {
				return err
			}
			if owner != nil && !slices.Contains(admins, *owner) {
				admins = append(admins, *owner)
			}
			th, _ := p["threshold"].(float64)
			spent, _ := p["spent"].(float64)
			amount, _ := p["amount"].(float64)
			return add(admins, "budget_threshold", fmt.Sprintf("Budget %s reached %.0f%%", str("name"), th),
				fmt.Sprintf("%.2f of %.2f %s spent this period.", spent, amount, str("currency")), "costs")
		case "backup.failed", "backup.verified", "backup.copy_failed", "backup.recover_failed":
			if e.Type == "backup.verified" {
				if ok, _ := p["ok"].(bool); ok {
					return nil
				}
			}
			var policy string
			var owner *string
			_ = tx.QueryRow(ctx, `SELECT COALESCE(p.name,'manual backup'), p.owner_id::text FROM backups b LEFT JOIN backup_policies p ON p.id=b.policy_id
				WHERE b.id=$1`, str("backup_id")).Scan(&policy, &owner)
			admins, err := withPermission(ctx, tx, authz.OrgAdmin)
			if err != nil {
				return err
			}
			if owner != nil && !slices.Contains(admins, *owner) {
				admins = append(admins, *owner)
			}
			title, kind := "Backup failed: "+policy, "backup_failed"
			switch e.Type {
			case "backup.verified":
				title, kind = "Restore test failed: "+policy, "backup_verification_failed"
			case "backup.copy_failed":
				title, kind = "Offsite backup copy failed: "+policy, "backup_copy_failed"
			case "backup.recover_failed":
				title, kind = "Offsite recovery failed: "+policy, "backup_recover_failed"
			}
			return add(admins, kind, title, str("error"), "backups/"+str("backup_id"))
		case "blueprint.test_finished":
			var by string
			if err := tx.QueryRow(ctx, `SELECT created_by::text FROM blueprint_tests WHERE id=$1 AND created_by IS NOT NULL`, str("test_id")).Scan(&by); err != nil {
				return nil
			}
			return add([]string{by}, "blueprint_test", "Blueprint test "+str("status"), "", "blueprints/"+str("blueprint_id"))
		}
		return nil
	})
}

// withPermission lists members (humans, enabled) whose role grants perm.
func withPermission(ctx context.Context, tx pgx.Tx, perm string) ([]string, error) {
	var roles []string
	for r, perms := range authz.Roles {
		if slices.Contains(perms, perm) {
			roles = append(roles, r)
		}
	}
	rows, err := tx.Query(ctx, `SELECT m.user_id::text FROM memberships m JOIN users u ON u.id=m.user_id
		WHERE m.role = ANY($1) AND u.kind='human' AND NOT u.disabled`, roles)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// Inbox lists a person's notifications in the tenant of tx.
func Inbox(ctx context.Context, tx pgx.Tx, userID string, unreadOnly bool, before string, limit int) ([]Notification, int, error) {
	var unread int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM notifications WHERE user_id=$1 AND read_at IS NULL`, userID).Scan(&unread); err != nil {
		return nil, 0, err
	}
	rows, err := tx.Query(ctx, `SELECT id,kind,title,body,link,created_at,read_at FROM notifications
		WHERE user_id=$1 AND (NOT $2 OR read_at IS NULL) AND ($4='' OR (created_at,id) < (SELECT created_at,id FROM notifications WHERE id=nullif($4,'')::uuid)) ORDER BY created_at DESC, id DESC LIMIT $3`, userID, unreadOnly, limit, before)
	if err != nil {
		return nil, 0, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Notification, error) {
		var n Notification
		err := r.Scan(&n.ID, &n.Kind, &n.Title, &n.Body, &n.Link, &n.CreatedAt, &n.ReadAt)
		return n, err
	})
	return out, unread, err
}

// MarkRead marks one (id set) or all of a person's notifications read.
func MarkRead(ctx context.Context, tx pgx.Tx, userID, id string) (int, error) {
	tag, err := tx.Exec(ctx, `UPDATE notifications SET read_at=now() WHERE user_id=$1 AND read_at IS NULL AND ($2 = '' OR id::text=$2)`, userID, id)
	return int(tag.RowsAffected()), err
}

// Activity is one entry of the organisation feed.
type Activity struct {
	Seq     int64     `json:"seq"`
	At      time.Time `json:"at"`
	Actor   string    `json:"actor"`
	Action  string    `json:"action"`
	Target  string    `json:"target"`
	Outcome string    `json:"outcome"`
}

// Feed returns recent audited activity, newest first, without payloads.
func Feed(ctx context.Context, tx pgx.Tx, beforeSeq int64, limit int) ([]Activity, error) {
	if beforeSeq <= 0 {
		beforeSeq = 1<<62 - 1
	}
	rows, err := tx.Query(ctx, `SELECT seq,ts,actor,action,target,outcome FROM audit_log
		WHERE seq < $1 AND action NOT IN ('credential.issued','authz.denied') ORDER BY seq DESC LIMIT $2`, beforeSeq, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Activity, error) {
		var a Activity
		err := r.Scan(&a.Seq, &a.At, &a.Actor, &a.Action, &a.Target, &a.Outcome)
		return a, err
	})
}
