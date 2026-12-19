// Package opskit sets up observability and backups for a product in one step (CAP-S2P-016):
// an escalation policy for the owner, a recovery runbook, a critical alert rule, SLOs, a
// restore-verified backup policy with a DR plan, and a Grafana dashboard through the change
// engine. What already exists is kept; a dry run shows the plan and changes nothing.
package opskit

import (
	"context"
	"errors"
	"fmt"
	"regexp"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/backup"
	"github.com/aetherion/aetherion/internal/change"
	"github.com/aetherion/aetherion/internal/dr"
	"github.com/aetherion/aetherion/internal/ops"
	"github.com/aetherion/aetherion/internal/platform/ids"
)

// Error is a request error with an HTTP status.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func bad(f string, a ...any) error { return &Error{400, fmt.Sprintf(f, a...)} }

// Service applies operations kits.
type Service struct {
	Ops     *ops.Service
	Backups *backup.Service
	DR      *dr.Service
	Changes *change.Service
}

// SLOSpec is one SLO to have.
type SLOSpec struct {
	Name      string  `json:"name"`
	SLI       string  `json:"sli"`
	Objective float64 `json:"objective"`
}

// BackupSpec asks for a restore-verified backup policy and a DR plan.
type BackupSpec struct {
	ConnectionID      string   `json:"connection_id"`
	Schemas           []string `json:"schemas"`
	IntervalHours     int      `json:"interval_hours"`
	RetentionDays     int      `json:"retention_days"`
	RPOMinutes        int      `json:"rpo_minutes"`
	RTOMinutes        int      `json:"rto_minutes"`
	DrillIntervalDays int      `json:"drill_interval_days"`
}

// DashboardSpec asks for a Grafana dashboard for the service.
type DashboardSpec struct {
	ConnectionID string `json:"connection_id"`
	Environment  string `json:"environment"`
}

// Input is an operations kit request. Omitted parts are not set up.
type Input struct {
	SLOs      []SLOSpec      `json:"slos"`
	Backup    *BackupSpec    `json:"backup"`
	Dashboard *DashboardSpec `json:"dashboard"`
	DryRun    bool           `json:"dry_run"`
}

// Item is one thing the kit has, made or plans to make.
type Item struct {
	Kind   string `json:"kind"`
	Name   string `json:"name"`
	Action string `json:"action"` // exists | create | created | requested
	ID     string `json:"id,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// Result is what the kit did.
type Result struct {
	ServiceID      string   `json:"service_id"`
	DryRun         bool     `json:"dry_run"`
	Items          []Item   `json:"items"`
	BackupPolicyID *string  `json:"backup_policy_id,omitempty"`
	DRPlanID       *string  `json:"dr_plan_id,omitempty"`
	Notes          []string `json:"notes"`
}

var nameRe = regexp.MustCompile(`^[a-z][a-z0-9-]{1,40}$`)

func (s *Service) find(ctx context.Context, tx pgx.Tx, q string, args ...any) (string, error) {
	var id string
	err := tx.QueryRow(ctx, q, args...).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return id, err
}

// Apply sets up what is missing, in dependency order.
func (s *Service) Apply(ctx context.Context, tx pgx.Tx, tenantID, cellID, userID, actor, serviceID string, in Input) (*Result, error) {
	if !ids.Valid(serviceID) {
		return nil, bad("invalid service id")
	}
	svc, err := s.Ops.GetService(ctx, tx, serviceID)
	if err != nil {
		return nil, err
	}
	if svc.OwnerID == nil {
		return nil, bad("service %s has no owner; set one first, the kit pages them", svc.Name)
	}
	if !nameRe.MatchString(svc.Name) {
		return nil, bad("service name %s is too long for derived names", svc.Name)
	}
	if len(in.SLOs) == 0 {
		in.SLOs = []SLOSpec{{Name: "availability", SLI: "share of requests answered without a server error", Objective: 99.5}}
	}
	if len(in.SLOs) > 10 {
		return nil, bad("at most 10 SLOs")
	}
	out := &Result{ServiceID: serviceID, DryRun: in.DryRun, Items: []Item{}, Notes: []string{}}
	add := func(kind, name, action, id, detail string) {
		out.Items = append(out.Items, Item{kind, name, action, id, detail})
	}
	made := func() string {
		if in.DryRun {
			return "create"
		}
		return "created"
	}

	// On-call: an escalation policy that pages the owner.
	if svc.EscalationPolicyID != nil {
		add("escalation_policy", "", "exists", *svc.EscalationPolicyID, "")
	} else {
		name := svc.Name + "-oncall"
		id := ""
		if !in.DryRun {
			p, err := s.Ops.CreatePolicy(ctx, tx, tenantID, cellID, actor, ops.PolicyInput{Name: name,
				Levels: []ops.Level{{DelayMinutes: 10, Targets: []ops.Target{{Kind: "user", ID: *svc.OwnerID}}}}, Repeats: 2})
			if err != nil {
				return nil, fmt.Errorf("escalation policy: %w", err)
			}
			id = p.ID
			if _, err := s.Ops.UpdateService(ctx, tx, tenantID, cellID, actor, serviceID, ops.ServiceInput{Name: svc.Name, EscalationPolicyID: &id}); err != nil {
				return nil, err
			}
		}
		add("escalation_policy", name, made(), id, "pages the owner, repeats twice")
	}

	// Runbook.
	rb, err := s.find(ctx, tx, `SELECT id::text FROM runbooks WHERE service_id=$1 ORDER BY created_at LIMIT 1`, serviceID)
	if err != nil {
		return nil, err
	}
	if rb != "" {
		add("runbook", "", "exists", rb, "")
	} else {
		name := svc.Name + "-recovery"
		if !in.DryRun {
			r, err := s.Ops.SaveRunbook(ctx, tx, tenantID, cellID, actor, ops.RunbookInput{Name: name, Title: "Recover " + svc.Title, ServiceID: &serviceID,
				Description: "Starting point created by the operations kit; replace the steps with the service's own.",
				Steps: []ops.RunbookStep{{Title: "Check the service's health, alerts and SLO burn"}, {Title: "Roll back the last deployment if it is the cause"},
					{Title: "Restore the newest verified backup if data is damaged"}, {Title: "Write down what happened for the postmortem"}}})
			if err != nil {
				return nil, fmt.Errorf("runbook: %w", err)
			}
			rb = r.ID
		}
		add("runbook", name, made(), rb, "generic recovery steps; edit them")
	}

	// Alerting.
	ar, err := s.find(ctx, tx, `SELECT id::text FROM alert_rules WHERE service_id=$1 AND enabled AND runbook_id IS NOT NULL LIMIT 1`, serviceID)
	if err != nil {
		return nil, err
	}
	if ar != "" {
		add("alert_rule", "", "exists", ar, "")
	} else {
		name := svc.Name + "-critical"
		if !in.DryRun {
			yes, sev := true, "sev2"
			r, err := s.Ops.CreateRule(ctx, tx, tenantID, cellID, actor, ops.RuleInput{Name: name, Match: &ops.RuleMatch{MinSeverity: "high"}, ServiceID: &serviceID,
				RunbookID: &rb, CreateIncident: &yes, IncidentSeverity: &sev})
			if err != nil {
				return nil, fmt.Errorf("alert rule: %w", err)
			}
			ar = r.ID
		}
		add("alert_rule", name, made(), ar, "high-severity alerts open a sev2 incident with the runbook")
	}

	// SLOs.
	for _, sl := range in.SLOs {
		id, err := s.find(ctx, tx, `SELECT id::text FROM slos WHERE service_id=$1 AND name=$2`, serviceID, sl.Name)
		if err != nil {
			return nil, err
		}
		if id != "" {
			add("slo", sl.Name, "exists", id, "")
			continue
		}
		if !in.DryRun {
			x, err := s.Ops.CreateSLO(ctx, tx, tenantID, cellID, actor, ops.SLOInput{ServiceID: serviceID, Name: sl.Name, SLI: sl.SLI, Objective: sl.Objective})
			if err != nil {
				return nil, fmt.Errorf("slo %s: %w", sl.Name, err)
			}
			id = x.ID
		}
		add("slo", sl.Name, made(), id, fmt.Sprintf("objective %.2f%%", sl.Objective))
	}

	// Backups and DR.
	if b := in.Backup; b != nil {
		if b.IntervalHours == 0 {
			b.IntervalHours = 24
		}
		if b.RetentionDays == 0 {
			b.RetentionDays = 14
		}
		if b.RPOMinutes == 0 {
			b.RPOMinutes = b.IntervalHours * 60
		}
		if b.RTOMinutes == 0 {
			b.RTOMinutes = 60
		}
		if b.DrillIntervalDays == 0 {
			b.DrillIntervalDays = 30
		}
		name := svc.Name + "-db"
		pid, err := s.find(ctx, tx, `SELECT id::text FROM backup_policies WHERE name=$1`, name)
		if err != nil {
			return nil, err
		}
		if pid != "" {
			add("backup_policy", name, "exists", pid, "")
		} else {
			if !in.DryRun {
				verify := true
				p, err := s.Backups.CreatePolicy(ctx, tx, tenantID, cellID, actor, svc.OwnerID, backup.PolicyInput{Name: name, ConnectionID: b.ConnectionID, Schemas: b.Schemas,
					IntervalHours: &b.IntervalHours, RetentionDays: &b.RetentionDays, Verify: &verify, RPOMinutes: &b.RPOMinutes, RTOMinutes: &b.RTOMinutes})
				if err != nil {
					return nil, fmt.Errorf("backup policy: %w", err)
				}
				pid = p.ID
			} else if !ids.Valid(b.ConnectionID) {
				return nil, bad("backup.connection_id is required")
			}
			add("backup_policy", name, made(), pid, fmt.Sprintf("every %dh, kept %d days, each backup restore-verified", b.IntervalHours, b.RetentionDays))
		}
		did, err := s.find(ctx, tx, `SELECT id::text FROM dr_plans WHERE name=$1`, svc.Name)
		if err != nil {
			return nil, err
		}
		if did != "" {
			add("dr_plan", svc.Name, "exists", did, "")
		} else {
			if !in.DryRun {
				p, err := s.DR.CreatePlan(ctx, tx, tenantID, cellID, actor, svc.OwnerID, dr.PlanInput{Name: svc.Name, PolicyIDs: []string{pid}, RPOMinutes: b.RPOMinutes,
					RTOMinutes: b.RTOMinutes, RunbookID: &rb, DrillIntervalDays: b.DrillIntervalDays})
				if err != nil {
					return nil, fmt.Errorf("dr plan: %w", err)
				}
				did = p.ID
			}
			add("dr_plan", svc.Name, made(), did, fmt.Sprintf("RPO %dm, RTO %dm, drill every %d days", b.RPOMinutes, b.RTOMinutes, b.DrillIntervalDays))
		}
		if !in.DryRun {
			out.BackupPolicyID, out.DRPlanID = &pid, &did
		}
		out.Notes = append(out.Notes, "run the backup policy and a DR drill; readiness needs a verified backup and a passed drill, not just the plan")
	}

	// Dashboard, through the change engine so policy, approval and evidence apply.
	if d := in.Dashboard; d != nil {
		if !ids.Valid(d.ConnectionID) {
			return nil, bad("dashboard.connection_id is required")
		}
		if d.Environment == "" {
			d.Environment = "production"
		}
		uid := "aeth-" + svc.Name
		panels := []any{map[string]any{"type": "text", "title": "About", "gridPos": map[string]any{"x": 0, "y": 0, "w": 24, "h": 3},
			"options": map[string]any{"mode": "markdown", "content": fmt.Sprintf("**%s** (tier %d, team %s). Managed by AETHERION; edits are overwritten by the next kit run.", svc.Title, svc.Tier, svc.Team)}}}
		for i, sl := range in.SLOs {
			panels = append(panels, map[string]any{"type": "text", "title": "SLO " + sl.Name, "gridPos": map[string]any{"x": (i % 3) * 8, "y": 3 + (i/3)*4, "w": 8, "h": 4},
				"options": map[string]any{"mode": "markdown", "content": fmt.Sprintf("%s\n\nobjective **%.2f%%**", sl.SLI, sl.Objective)}})
		}
		req := change.Request{ConnectionID: d.ConnectionID, Operation: "grafana.upsert_dashboard", Environment: d.Environment, Title: "operations kit: dashboard for " + svc.Name,
			Params: map[string]any{"uid": uid, "title": svc.Title + " (" + svc.Name + ")", "model": map[string]any{"tags": []any{"aetherion", svc.Name}, "panels": panels}}}
		if in.DryRun {
			add("dashboard", uid, "create", "", "grafana.upsert_dashboard change request")
		} else {
			c, _, err := s.Changes.Create(ctx, tx, tenantID, cellID, userID, actor, req, "service:"+serviceID)
			if err != nil {
				return nil, fmt.Errorf("dashboard: %w", err)
			}
			add("dashboard", uid, "requested", c.ID, "change request "+c.Status)
		}
	}

	if !in.DryRun {
		n := 0
		for _, it := range out.Items {
			if it.Action != "exists" {
				n++
			}
		}
		if _, err := audit.Append(ctx, tx, tenantID, cellID, audit.Entry{Actor: actor, ActorKind: "user", Action: "operations_kit.applied", Target: "service:" + serviceID,
			Outcome: "success", Payload: map[string]any{"items": out.Items, "changed": n}}); err != nil {
			return nil, err
		}
	}
	return out, nil
}
