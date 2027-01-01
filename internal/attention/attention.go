// Package attention lists what in an organization waits for a person: decisions this person may
// take, requests of theirs that others decide, and things that went wrong and were not resolved.
// It stores nothing. Every entry is read from the module that owns it and disappears there.
package attention

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/authz"
)

// Kinds of entries.
const (
	Decide  = "decide"  // the caller may decide
	Waiting = "waiting" // the caller asked, someone else decides
	Fix     = "fix"     // something failed, is incomplete or has an unknown outcome
)

// PerSource bounds how many entries one source lists; Group.Total counts all.
const PerSource = 20

// Viewer is who is asking.
type Viewer struct {
	UserID, Actor, Role string
	Can                 func(perm string) bool
	// StandsIn are the people the viewer may decide for.
	StandsIn []StandsIn
}

// StandsIn is a person the viewer stands in for, with that person's role.
type StandsIn struct {
	User  string                 `json:"user"`
	Actor string                 `json:"actor"`
	Role  string                 `json:"role"`
	Can   func(perm string) bool `json:"-"`
}

// Item is one thing to look at.
type Item struct {
	ID     string    `json:"id"`
	Title  string    `json:"title"`
	Detail string    `json:"detail"`
	Since  time.Time `json:"since"`
	Link   string    `json:"link"` // console path below the organization
}

// Group holds the entries of one source.
type Group struct {
	Source string `json:"source"`
	Kind   string `json:"kind"`
	Label  string `json:"label"`
	Total  int    `json:"total"`
	Items  []Item `json:"items"` // oldest first
}

// Inbox is the whole list.
type Inbox struct {
	Decide  int     `json:"decide"`
	Waiting int     `json:"waiting"`
	Fix     int     `json:"fix"`
	Groups  []Group `json:"groups"`
}

// approval is a kind of request that somebody decides. from selects id, title, detail, since and mine;
// decidable narrows it to what the viewer may decide ($1 user id, $2 actor, $3 role, $4 whether the
// viewer may decide without standing in for anyone, $5 the people the viewer stands in for). Sources a
// stand-in may decide also select asked, who made the request.
type approval struct {
	source, label, link string
	withID              bool
	decide, read        string
	from                string
	decidable           string
}

// notOwn holds for a request the viewer did not make, and that not everyone they decide for made.
const notOwn = `NOT mine AND ($4 OR EXISTS (SELECT 1 FROM jsonb_array_elements($5) p WHERE NOT coalesce(p->>'user'=ANY(asked) OR p->>'actor'=ANY(asked),false)))`

var approvals = []approval{
	{"changes", "Changes", "changes/", true, authz.ChangeApprove, authz.ChangeRead,
		`SELECT c.id::text AS id, coalesce(nullif(c.title,''),c.operation) AS title, c.environment||', '||c.risk_level||' risk' AS detail, c.updated_at AS since,
			c.requested_by::text=$1 AS mine, NOT EXISTS (SELECT 1 FROM approvals a WHERE a.change_id=c.id AND a.decided_by::text=$1 AND a.invalidated_at IS NULL) AND (
				($4 AND coalesce(c.policy->'required_roles','[]')?$3) OR EXISTS (SELECT 1 FROM jsonb_array_elements($5) p
					WHERE coalesce(c.policy->'required_roles','[]')?(p->>'role') AND p->>'user'<>c.requested_by::text
					AND NOT EXISTS (SELECT 1 FROM approvals a WHERE a.change_id=c.id AND a.invalidated_at IS NULL AND p->>'user' IN (a.decided_by::text,a.on_behalf_of::text)))) AS open
		FROM change_requests c WHERE c.status='awaiting_approval'`, `open AND NOT mine`},
	{"resources", "Resource requests", "resources", false, authz.ResourceApprove, authz.ResourceRead,
		`SELECT id::text AS id, 'Resource for '||coalesce(nullif(purpose,''),'a project') AS title, '' AS detail, created_at AS since, requested_by::text=$1 AS mine
		FROM resource_allocations WHERE status='requested'`, `NOT mine`},
	{"migrations", "Migration steps", "migrations", false, authz.MigrationApprove, authz.MigrationRead,
		`SELECT a.id::text AS id, m.name AS title, a.kind||coalesce(': '||nullif(a.reason,''),'') AS detail, a.created_at AS since, a.requested_by::text IN ($1,$2) AS mine, ARRAY[a.requested_by::text] AS asked
		FROM migration_approvals a JOIN migrations m ON m.id=a.migration_id WHERE a.status='pending'`, notOwn},
	{"transfers", "Cutovers", "migrations", false, authz.MigrationApprove, authz.MigrationRead,
		`SELECT id::text AS id, name AS title, coalesce(cutover_reason,'') AS detail, updated_at AS since, cutover_requested_by=$2 AS mine, ARRAY[cutover_requested_by] AS asked FROM registry_migrations WHERE status='cutover_pending'
		UNION ALL SELECT id::text, name, coalesce(cutover_reason,''), updated_at, cutover_requested_by=$2, ARRAY[cutover_requested_by] FROM tree_migrations WHERE status='cutover_pending'`, notOwn},
	{"remote", "Remote access", "remote", false, authz.RemoteApprove, authz.RemoteRead,
		`SELECT g.id::text AS id, t.name AS title, g.minutes||' min: '||g.reason AS detail, g.created_at AS since, (g.requested_by=$2 OR g.user_id::text=$1) AS mine, ARRAY[g.requested_by,g.user_id::text] AS asked
		FROM rm_grants g JOIN rm_targets t ON t.id=g.target_id WHERE g.status='pending'`, notOwn},
	{"emergency_access", "Emergency access", "governance", false, authz.MembersManage, authz.OrgRead,
		`SELECT e.id::text AS id, u.email||' asks to act as '||e.role AS title, e.minutes||' min: '||e.reason AS detail, e.requested_at AS since, e.user_id::text=$1 AS mine
		FROM emergency_access e JOIN users u ON u.id=e.user_id WHERE e.status='pending' AND e.requested_at>now()-interval '4 hours'`, `NOT mine`},
	{"emergency_reviews", "Emergency access to review", "governance", false, authz.MembersManage, authz.MembersManage,
		`SELECT e.id::text AS id, u.email||' acted as '||e.role AS title, e.reason AS detail, least(e.ended_at,e.expires_at) AS since, e.user_id::text=$1 AS mine
		FROM emergency_access e JOIN users u ON u.id=e.user_id WHERE e.status='granted' AND e.needs_review AND e.reviewed_at IS NULL AND (e.ended_at IS NOT NULL OR e.expires_at<=now())`, `NOT mine`},
	{"queries", "Data queries", "developer", false, authz.DataApprove, authz.DataRead,
		`SELECT id::text AS id, statement||' query' AS title, coalesce(reason,'') AS detail, created_at AS since, requested_by=$2 AS mine FROM dx_queries WHERE status='pending_approval'`, `NOT mine`},
	{"brokerage", "Purchases", "resources", false, authz.BrokerApprove, authz.BrokerRead,
		`SELECT r.id::text AS id, o.name AS title, coalesce(r.justification,'') AS detail, r.created_at AS since, (r.requested_by=$2 OR r.requester_user_id::text=$1) AS mine
		FROM brk_requests r JOIN brk_offerings o ON o.id=r.offering_id WHERE r.status='submitted'`, `NOT mine`},
	{"experiments", "Fault experiments", "disaster-recovery", false, authz.ChangeApprove, authz.ChangeRead,
		`SELECT id::text AS id, name AS title, environment AS detail, created_at AS since, requester_id::text=$1 AS mine FROM fault_experiments WHERE status='pending_approval'`, `NOT mine`},
	{"agents", "Agent workflows", "developer", false, authz.AIApprove, authz.AIRead,
		`SELECT id::text AS id, name AS title, '' AS detail, created_at AS since, created_by=$2 AS mine FROM agent_workflows WHERE status='awaiting_approval'`, `NOT mine`},
	{"ai_tools", "AI tool calls", "developer", false, authz.AIApprove, authz.AIRead,
		`SELECT c.id::text AS id, t.name AS title, 'requested by an AI agent' AS detail, c.created_at AS since, false AS mine
		FROM ai_tool_calls c JOIN ai_tools t ON t.id=c.tool_id WHERE c.status='pending'`, `NOT mine`},
	{"reviews", "Work items", "startup", false, authz.WorkRead, authz.WorkRead,
		`SELECT a.id::text AS id, i.title AS title, coalesce(a.note,'') AS detail, a.created_at AS since, a.requested_by::text IN ($1,$2) AS mine, a.approver_id::text=$1 AS open
		FROM pm_approvals a JOIN pm_items i ON i.id=a.item_id WHERE a.status='pending'`, `open`},
}

// problem is a kind of thing that went wrong. from selects id, title, detail and since.
type problem struct {
	source, label, link string
	withID              bool
	read, from          string
}

// followUpDays is how long an unsuccessful change stays listed. Later ones are in the change list.
const followUpDays = "14"

var problems = []problem{
	{"incidents", "Open incidents", "incidents", false, authz.OpsRead,
		`SELECT id::text AS id, '#'||number||' '||title AS title, severity||', '||status AS detail, started_at AS since FROM incidents WHERE status NOT IN ('resolved','closed')`},
	{"change_outcomes", "Changes without a good outcome", "changes/", true, authz.ChangeRead,
		`SELECT c.id::text AS id, coalesce(nullif(c.title,''),c.operation) AS title, c.environment||', '||replace(c.status,'_',' ') AS detail, c.updated_at AS since
		FROM change_requests c WHERE c.status IN ('inconclusive','partially_applied','verification_failed','failed') AND c.updated_at>now()-interval '` + followUpDays + ` days'
		AND NOT EXISTS (SELECT 1 FROM change_requests n WHERE n.connection_id=c.connection_id AND n.operation=c.operation AND n.status='succeeded' AND n.created_at>c.created_at
			AND (n.target_entity_id=c.target_entity_id OR (c.target_entity_id IS NULL AND n.params=c.params)))`},
	{"environments", "Environments that failed", "environments/", true, authz.EnvironmentRead,
		`SELECT id::text AS id, name AS title, replace(status,'_',' ')||coalesce(': '||left(nullif(error,''),300),'') AS detail, updated_at AS since FROM environments WHERE status IN ('failed','teardown_failed')`},
	{"connections", "Connections that cannot be read", "connections", false, authz.ConnectionRead,
		`SELECT id::text AS id, name AS title, left(last_error,300) AS detail, coalesce(last_discovery_at,created_at) AS since FROM connections WHERE status<>'retired' AND coalesce(last_error,'')<>''`},
	{"partial_reads", "Connections read only in part", "connections", false, authz.ConnectionRead,
		`SELECT id::text AS id, name AS title, left(last_warnings->>0,300)||CASE WHEN jsonb_array_length(last_warnings)>1 THEN ' (and '||jsonb_array_length(last_warnings)-1||' more)' ELSE '' END AS detail,
			coalesce(last_discovery_at,created_at) AS since FROM connections WHERE status<>'retired' AND coalesce(last_error,'')='' AND jsonb_typeof(last_warnings)='array' AND last_warnings<>'[]'`},
	{"unread", "Connections never read", "connections", false, authz.ConnectionRead,
		`SELECT id::text AS id, name AS title, 'run a discovery to see what is there' AS detail, created_at AS since FROM connections
		WHERE status<>'retired' AND last_discovery_at IS NULL AND coalesce(last_error,'')='' AND created_at<now()-interval '15 minutes'`},
	{"backups", "Backup policies whose last backup failed", "backups", false, authz.BackupRead,
		`SELECT p.id::text AS id, p.name AS title, replace(b.status,'_',' ')||coalesce(': '||left(nullif(b.error,''),300),'') AS detail, b.started_at AS since FROM backup_policies p
		JOIN LATERAL (SELECT status,error,started_at FROM backups WHERE policy_id=p.id AND status<>'running' ORDER BY started_at DESC LIMIT 1) b ON true
		WHERE p.enabled AND b.status IN ('failed','verification_failed')`},
}

// List reads the inbox of a viewer. Sources they may not read are left out.
func List(ctx context.Context, tx pgx.Tx, v Viewer) (*Inbox, error) {
	in := &Inbox{Groups: []Group{}}
	const page = `SELECT id,title,detail,since,count(*) OVER() FROM (%s) q WHERE %s ORDER BY since,id LIMIT %d`
	for _, a := range approvals {
		own, places := v.Can(a.decide), []StandsIn{}
		for _, p := range v.StandsIn {
			if p.Can(a.decide) {
				places = append(places, p)
			}
		}
		who := []any{v.UserID, v.Actor, v.Role, own, places}
		if own || len(places) > 0 {
			if err := in.read(ctx, tx, Group{Source: a.source, Kind: Decide, Label: a.label}, a.link, a.withID, fmt.Sprintf(page, typed+a.from, a.decidable, PerSource), who...); err != nil {
				return nil, err
			}
		}
		if v.Can(a.read) {
			if err := in.read(ctx, tx, Group{Source: a.source, Kind: Waiting, Label: a.label}, a.link, a.withID, fmt.Sprintf(page, typed+a.from, "mine", PerSource), who...); err != nil {
				return nil, err
			}
		}
	}
	for _, p := range problems {
		if !v.Can(p.read) {
			continue
		}
		if err := in.read(ctx, tx, Group{Source: p.source, Kind: Fix, Label: p.label}, p.link, p.withID, fmt.Sprintf(page, p.from, "true", PerSource)); err != nil {
			return nil, err
		}
	}
	return in, nil
}

// typed gives the viewer parameters a type in sources that do not use all of them.
const typed = `WITH viewer AS (SELECT $1::text, $2::text, $3::text, $4::bool, $5::jsonb) `

func (in *Inbox) read(ctx context.Context, tx pgx.Tx, g Group, link string, withID bool, sql string, args ...any) error {
	rows, err := tx.Query(ctx, sql, args...)
	if err != nil {
		return fmt.Errorf("attention %s: %w", g.Source, err)
	}
	g.Items, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (i Item, err error) {
		err = r.Scan(&i.ID, &i.Title, &i.Detail, &i.Since, &g.Total)
		i.Link = link
		if withID {
			i.Link += i.ID
		}
		return
	})
	if err != nil {
		return fmt.Errorf("attention %s: %w", g.Source, err)
	}
	if g.Total == 0 {
		return nil
	}
	switch g.Kind {
	case Decide:
		in.Decide += g.Total
	case Waiting:
		in.Waiting += g.Total
	default:
		in.Fix += g.Total
	}
	in.Groups = append(in.Groups, g)
	return nil
}
