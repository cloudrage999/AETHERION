package compliance

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/audit"
	"github.com/aetherion/aetherion/internal/evidence"
	"github.com/aetherion/aetherion/internal/inventory"
	"github.com/aetherion/aetherion/internal/ops"
	"github.com/aetherion/aetherion/internal/platform/db"
	"github.com/aetherion/aetherion/internal/platform/ids"
)

// ---- controls, checks and framework mappings (CAP-SEC-020/026/027) ----

// Mapping links a control to a framework requirement it produces evidence for.
type Mapping struct {
	Framework string `json:"framework"`
	Clause    string `json:"clause"`
}

// Result is one control evaluated now.
type Result struct {
	Control  string         `json:"control"`
	Title    string         `json:"title"`
	Category string         `json:"category"`
	Status   string         `json:"status"` // pass | fail | not_applicable | unknown
	Detail   string         `json:"detail"`
	Facts    map[string]any `json:"facts"`
	Mappings []Mapping      `json:"mappings"`
}

type check struct {
	id, title, category, description string
	maps                             []Mapping
	run                              func(ctx context.Context, tx pgx.Tx, s *Service, tenantID string) (status, detail string, facts map[string]any, err error)
}

// Framework is a standard with the requirements AETHERION's controls map to.
type Framework struct {
	ID      string            `json:"id"`
	Name    string            `json:"name"`
	Version string            `json:"version"`
	Clauses map[string]string `json:"-"`
}

// Frameworks AETHERION maps controls to.
var Frameworks = []Framework{
	{ID: "iso27001", Name: "ISO/IEC 27001 Annex A", Version: "2022", Clauses: map[string]string{
		"A.5.9": "Inventory of information and other associated assets", "A.5.17": "Authentication information", "A.5.18": "Access rights",
		"A.5.21": "Managing information security in the ICT supply chain", "A.5.24": "Information security incident management planning and preparation",
		"A.5.27": "Learning from information security incidents", "A.5.28": "Collection of evidence", "A.5.33": "Protection of records",
		"A.8.6": "Capacity management", "A.8.9": "Configuration management", "A.8.10": "Information deletion", "A.8.13": "Information backup",
		"A.8.15": "Logging", "A.8.24": "Use of cryptography", "A.8.32": "Change management"}},
	{ID: "soc2", Name: "SOC 2 Trust Services Criteria", Version: "2017 (rev. 2022)", Clauses: map[string]string{
		"CC4.1": "Ongoing and/or separate evaluations of internal control", "CC6.1": "Logical access security software, infrastructure and architectures",
		"CC6.2": "Registration and authorization of users", "CC6.3": "Role-based access, modification and removal",
		"CC7.2": "Monitoring system components for anomalies", "CC7.3": "Evaluation of security events", "CC7.4": "Incident response",
		"CC7.5": "Recovery from identified incidents", "CC8.1": "Change management", "A1.1": "Capacity management", "A1.2": "Backup and recovery infrastructure",
		"A1.3": "Recovery plan testing"}},
	{ID: "nist-csf", Name: "NIST Cybersecurity Framework", Version: "2.0", Clauses: map[string]string{
		"ID.AM-01": "Inventories of hardware managed by the organization are maintained", "ID.IM-03": "Improvements are identified from execution of operational processes",
		"PR.AA-01": "Identities and credentials for authorized users, services and hardware are managed", "PR.AA-05": "Access permissions are defined, managed, enforced and reviewed",
		"PR.DS-11": "Backups of data are created, protected, maintained and tested", "PR.PS-01": "Configuration management practices are established and applied",
		"PR.PS-04": "Log records are generated and made available for continuous monitoring", "RS.MA-01": "The incident response plan is executed once an incident is declared"}},
	{ID: "nist-800-53", Name: "NIST SP 800-53", Version: "Rev. 5", Clauses: map[string]string{
		"AC-2": "Account Management", "AU-9": "Protection of Audit Information", "AU-10": "Non-repudiation", "AU-11": "Audit Record Retention",
		"CM-2": "Baseline Configuration", "CM-3": "Configuration Change Control", "CM-4": "Impact Analyses", "CM-8": "System Component Inventory",
		"CP-4": "Contingency Plan Testing", "CP-9": "System Backup", "IA-5": "Authenticator Management", "IR-4": "Incident Handling",
		"IR-8": "Incident Response Plan", "PS-4": "Personnel Termination", "SC-28": "Protection of Information at Rest", "SI-7": "Software, Firmware, and Information Integrity",
		"SI-12": "Information Management and Retention"}},
	{ID: "cis", Name: "CIS Critical Security Controls", Version: "v8", Clauses: map[string]string{
		"1.1": "Establish and Maintain Detailed Enterprise Asset Inventory", "3.11": "Encrypt Sensitive Data at Rest", "4.1": "Establish and Maintain a Secure Configuration Process",
		"5.3": "Disable Dormant Accounts", "6.2": "Establish an Access Revoking Process", "8.2": "Collect Audit Logs", "8.10": "Retain Audit Logs",
		"11.2": "Perform Automated Backups", "11.5": "Test Data Recovery", "17.4": "Establish and Maintain an Incident Response Process", "17.8": "Conduct Post-Incident Reviews"}},
	{ID: "slsa", Name: "SLSA", Version: "1.0", Clauses: map[string]string{
		"build-provenance-authentic": "Provenance is authentic: signed so consumers can verify it was not forged (supporting evidence for blueprint artifacts only)"}},
	{ID: "owasp-samm", Name: "OWASP SAMM", Version: "2.0", Clauses: map[string]string{
		"I-SB": "Implementation: Secure Build", "I-SD": "Implementation: Secure Deployment (incl. secret management)", "O-IM": "Operations: Incident Management",
		"O-EM": "Operations: Environment Management", "O-OM": "Operations: Operational Management (data protection, retention)"}},
}

func m(pairs ...string) []Mapping {
	out := make([]Mapping, 0, len(pairs)/2)
	for i := 0; i+1 < len(pairs); i += 2 {
		out = append(out, Mapping{pairs[i], pairs[i+1]})
	}
	return out
}

func count(ctx context.Context, tx pgx.Tx, q string, args ...any) (int, error) {
	var n int
	err := tx.QueryRow(ctx, q, args...).Scan(&n)
	return n, err
}

func passIf(ok bool) string {
	if ok {
		return "pass"
	}
	return "fail"
}

var checks = []check{
	{id: "AUD-1", title: "Tamper-evident audit trail verifies", category: "Audit",
		maps: m("iso27001", "A.8.15", "soc2", "CC7.2", "nist-csf", "PR.PS-04", "nist-800-53", "AU-9", "cis", "8.2"),
		run: func(ctx context.Context, tx pgx.Tx, s *Service, t string) (string, string, map[string]any, error) {
			v, err := audit.Verify(ctx, tx, t)
			if err != nil {
				return "", "", nil, err
			}
			f := map[string]any{"entries": v.Entries, "head_seq": v.HeadSeq, "pruned_through_seq": v.PrunedThroughSeq}
			if !v.Valid {
				return "fail", fmt.Sprintf("Chain broken at seq %d: %s", v.BrokenAtSeq, v.Problem), f, nil
			}
			return "pass", fmt.Sprintf("%d entries re-hashed and linked", v.Entries), f, nil
		}},
	{id: "AUD-2", title: "Audit trail anchored within the last 7 days", category: "Audit",
		maps: m("iso27001", "A.8.15", "soc2", "CC7.2", "nist-800-53", "AU-10"),
		run: func(ctx context.Context, tx pgx.Tx, s *Service, t string) (string, string, map[string]any, error) {
			var at *time.Time
			if err := tx.QueryRow(ctx, `SELECT max(created_at) FROM audit_anchors`).Scan(&at); err != nil {
				return "", "", nil, err
			}
			if at == nil {
				return "fail", "No signed anchor of the audit chain exists", map[string]any{}, nil
			}
			age := time.Since(*at)
			return passIf(age <= 7*24*time.Hour), fmt.Sprintf("Latest anchor %s ago", age.Round(time.Minute)), map[string]any{"latest_anchor_at": at}, nil
		}},
	{id: "RET-1", title: "Audit and evidence retention configured (at least 1 year of audit)", category: "Retention",
		maps: m("iso27001", "A.5.33", "nist-800-53", "AU-11", "cis", "8.10", "owasp-samm", "O-OM"),
		run: func(ctx context.Context, tx pgx.Tx, s *Service, t string) (string, string, map[string]any, error) {
			st, err := s.GetSettings(ctx, tx)
			if err != nil {
				return "", "", nil, err
			}
			f := map[string]any{"configured": st.Configured, "audit_days": st.AuditDays, "evidence_days": st.EvidenceDays, "legal_hold": st.LegalHold}
			if !st.Configured {
				return "fail", "Retention has not been decided; defaults keep everything", f, nil
			}
			return passIf(st.AuditDays >= 365), fmt.Sprintf("Audit kept %d days, evidence %d days", st.AuditDays, st.EvidenceDays), f, nil
		}},
	{id: "RET-2", title: "Inventory history retention set for every data classification", category: "Retention",
		maps: m("iso27001", "A.8.10", "nist-800-53", "SI-12", "owasp-samm", "O-OM"),
		run: func(ctx context.Context, tx pgx.Tx, s *Service, t string) (string, string, map[string]any, error) {
			n, err := count(ctx, tx, `SELECT count(DISTINCT classification) FROM retention_policies`)
			return passIf(n == 4), fmt.Sprintf("%d of 4 classifications have a retention policy", n), map[string]any{"classifications": n}, err
		}},
	{id: "IAM-1", title: "Access review completed in the last 90 days", category: "Identity",
		maps: m("iso27001", "A.5.18", "soc2", "CC6.2", "nist-csf", "PR.AA-05", "nist-800-53", "AC-2"),
		run: func(ctx context.Context, tx pgx.Tx, s *Service, t string) (string, string, map[string]any, error) {
			var at *time.Time
			if err := tx.QueryRow(ctx, `SELECT max(completed_at) FROM access_reviews WHERE status='completed'`).Scan(&at); err != nil {
				return "", "", nil, err
			}
			if at == nil {
				return "fail", "No access review has been completed", map[string]any{}, nil
			}
			return passIf(time.Since(*at) <= 90*24*time.Hour), "Last completed " + at.Format("2006-01-02"), map[string]any{"last_completed_at": at}, nil
		}},
	{id: "IAM-2", title: "API tokens expire within 90 days", category: "Identity",
		maps: m("iso27001", "A.5.17", "nist-csf", "PR.AA-01", "nist-800-53", "IA-5"),
		run: func(ctx context.Context, tx pgx.Tx, s *Service, t string) (string, string, map[string]any, error) {
			total, err := count(ctx, tx, `SELECT count(*) FROM api_tokens WHERE revoked_at IS NULL AND expires_at > now()`)
			if err != nil {
				return "", "", nil, err
			}
			long, err := count(ctx, tx, `SELECT count(*) FROM api_tokens WHERE revoked_at IS NULL AND expires_at > now() AND expires_at - created_at > interval '90 days 1 hour'`)
			return passIf(long == 0), fmt.Sprintf("%d of %d active token(s) live longer than 90 days", long, total), map[string]any{"active": total, "long_lived": long}, err
		}},
	{id: "IAM-3", title: "No live credentials for disabled or removed accounts", category: "Identity",
		maps: m("iso27001", "A.5.18", "soc2", "CC6.3", "nist-800-53", "PS-4", "cis", "6.2"),
		run: func(ctx context.Context, tx pgx.Tx, s *Service, t string) (string, string, map[string]any, error) {
			n, err := count(ctx, tx, `SELECT count(*) FROM api_tokens k JOIN users u ON u.id=k.user_id WHERE k.revoked_at IS NULL AND k.expires_at > now()
				AND (u.disabled OR NOT EXISTS (SELECT 1 FROM memberships m WHERE m.user_id=k.user_id))`)
			return passIf(n == 0), fmt.Sprintf("%d live token(s) belong to disabled or removed accounts", n), map[string]any{"orphaned_tokens": n}, err
		}},
	{id: "CHG-1", title: "Production changes were approved by someone other than the requester", category: "Change",
		maps: m("iso27001", "A.8.32", "soc2", "CC8.1", "nist-800-53", "CM-3"),
		run: func(ctx context.Context, tx pgx.Tx, s *Service, t string) (string, string, map[string]any, error) {
			total, err := count(ctx, tx, `SELECT count(*) FROM change_requests WHERE environment='production' AND created_at > now()-interval '90 days'
				AND status IN ('executing','executed','verifying','succeeded','verification_failed','inconclusive','failed','partially_applied')`)
			if err != nil || total == 0 {
				return "not_applicable", "No production change executed in 90 days", map[string]any{"executed": 0}, err
			}
			bad, err := count(ctx, tx, `SELECT count(*) FROM change_requests c WHERE c.environment='production' AND c.created_at > now()-interval '90 days'
				AND c.status IN ('executing','executed','verifying','succeeded','verification_failed','inconclusive','failed','partially_applied')
				AND NOT EXISTS (SELECT 1 FROM approvals a WHERE a.change_id=c.id AND a.decision='approved' AND a.invalidated_at IS NULL AND a.decided_by<>c.requested_by)`)
			return passIf(bad == 0), fmt.Sprintf("%d of %d production change(s) lack an independent approval", bad, total), map[string]any{"executed": total, "unapproved": bad}, err
		}},
	{id: "CHG-2", title: "Executed changes recorded verification evidence", category: "Change",
		maps: m("iso27001", "A.8.32", "soc2", "CC8.1", "nist-800-53", "CM-4"),
		run: func(ctx context.Context, tx pgx.Tx, s *Service, t string) (string, string, map[string]any, error) {
			total, err := count(ctx, tx, `SELECT count(*) FROM change_requests WHERE created_at > now()-interval '90 days'
				AND status IN ('succeeded','verification_failed','inconclusive','failed','partially_applied')`)
			if err != nil || total == 0 {
				return "not_applicable", "No change finished in 90 days", map[string]any{"finished": 0}, err
			}
			missing, err := count(ctx, tx, `SELECT count(*) FROM change_requests WHERE created_at > now()-interval '90 days'
				AND status IN ('succeeded','verification_failed','inconclusive','failed','partially_applied') AND evidence_id IS NULL`)
			return passIf(missing == 0), fmt.Sprintf("%d of %d finished change(s) have no evidence bundle", missing, total), map[string]any{"finished": total, "missing": missing}, err
		}},
	{id: "BDR-1", title: "Production databases have a verified backup from the last 7 days", category: "Resilience",
		maps: m("iso27001", "A.8.13", "soc2", "A1.2", "nist-csf", "PR.DS-11", "nist-800-53", "CP-9", "cis", "11.2"),
		run: func(ctx context.Context, tx pgx.Tx, s *Service, t string) (string, string, map[string]any, error) {
			total, err := count(ctx, tx, `SELECT count(*) FROM connections WHERE tier='production' AND provider='postgresql' AND retired_at IS NULL`)
			if err != nil || total == 0 {
				return "not_applicable", "No production database connection", map[string]any{"production_databases": 0}, err
			}
			bad, err := count(ctx, tx, `SELECT count(*) FROM connections c WHERE c.tier='production' AND c.provider='postgresql' AND c.retired_at IS NULL
				AND NOT EXISTS (SELECT 1 FROM backups b WHERE b.connection_id=c.id AND b.status='verified' AND b.verified_at > now()-interval '7 days')`)
			return passIf(bad == 0), fmt.Sprintf("%d of %d production database(s) lack a recent verified backup", bad, total), map[string]any{"production_databases": total, "unprotected": bad}, err
		}},
	{id: "BDR-2", title: "Restore tests in the last 30 days all passed", category: "Resilience",
		maps: m("soc2", "A1.3", "nist-800-53", "CP-4", "cis", "11.5", "iso27001", "A.8.13"),
		run: func(ctx context.Context, tx pgx.Tx, s *Service, t string) (string, string, map[string]any, error) {
			ok, err := count(ctx, tx, `SELECT count(*) FROM backups WHERE status='verified' AND verified_at > now()-interval '30 days'`)
			if err != nil {
				return "", "", nil, err
			}
			failed, err := count(ctx, tx, `SELECT count(*) FROM backups WHERE status='verification_failed' AND started_at > now()-interval '30 days'`)
			if err != nil || ok+failed == 0 {
				return "not_applicable", "No restore test ran in 30 days", map[string]any{}, err
			}
			return passIf(failed == 0), fmt.Sprintf("%d passed, %d failed", ok, failed), map[string]any{"passed": ok, "failed": failed}, nil
		}},
	{id: "INV-1", title: "At least 90% of production assets have an owner", category: "Asset management",
		maps: m("iso27001", "A.5.9", "nist-csf", "ID.AM-01", "nist-800-53", "CM-8", "cis", "1.1"),
		run: func(ctx context.Context, tx pgx.Tx, s *Service, t string) (string, string, map[string]any, error) {
			var total, owned int
			if err := tx.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE e.owner_ref<>'') FROM entities e JOIN connections c ON c.id=e.connection_id
				WHERE c.tier='production' AND e.lifecycle_state<>'missing' AND e.management_mode<>'retired'`).Scan(&total, &owned); err != nil {
				return "", "", nil, err
			}
			if total == 0 {
				return "not_applicable", "No production assets in inventory", map[string]any{"assets": 0}, nil
			}
			pct := float64(owned) * 100 / float64(total)
			return passIf(pct >= 90), fmt.Sprintf("%.0f%% of %d production asset(s) have an owner", pct, total), map[string]any{"assets": total, "owned": owned}, nil
		}},
	{id: "INV-2", title: "Governed resources match their desired state (no drift)", category: "Configuration",
		maps: m("iso27001", "A.8.9", "nist-csf", "PR.PS-01", "nist-800-53", "CM-2", "cis", "4.1", "owasp-samm", "O-EM"),
		run: func(ctx context.Context, tx pgx.Tx, s *Service, t string) (string, string, map[string]any, error) {
			governed, err := count(ctx, tx, `SELECT count(*) FROM entities WHERE desired_state IS NOT NULL`)
			if err != nil || governed == 0 {
				return "not_applicable", "No resource has a desired state", map[string]any{"governed": 0}, err
			}
			d, err := inventory.Drift(ctx, tx)
			return passIf(len(d) == 0), fmt.Sprintf("%d of %d governed resource(s) drifted", len(d), governed), map[string]any{"governed": governed, "drifted": len(d)}, err
		}},
	{id: "SUP-1", title: "Published blueprints are signed", category: "Supply chain",
		maps: m("iso27001", "A.5.21", "nist-800-53", "SI-7", "slsa", "build-provenance-authentic", "owasp-samm", "I-SB"),
		run: func(ctx context.Context, tx pgx.Tx, s *Service, t string) (string, string, map[string]any, error) {
			total, err := count(ctx, tx, `SELECT count(*) FROM blueprints WHERE status='published'`)
			if err != nil || total == 0 {
				return "not_applicable", "No published blueprint", map[string]any{"published": 0}, err
			}
			unsigned, err := count(ctx, tx, `SELECT count(*) FROM blueprints WHERE status='published' AND (signature IS NULL OR key_id IS NULL)`)
			return passIf(unsigned == 0), fmt.Sprintf("%d of %d published blueprint(s) unsigned", unsigned, total), map[string]any{"published": total, "unsigned": unsigned}, err
		}},
	{id: "OPS-1", title: "Tier-1 services have an escalation path", category: "Incident response",
		maps: m("iso27001", "A.5.24", "soc2", "CC7.3", "nist-800-53", "IR-8", "cis", "17.4", "owasp-samm", "O-IM"),
		run: func(ctx context.Context, tx pgx.Tx, s *Service, t string) (string, string, map[string]any, error) {
			total, err := count(ctx, tx, `SELECT count(*) FROM ops_services WHERE tier=1`)
			if err != nil || total == 0 {
				return "not_applicable", "No tier-1 service registered", map[string]any{"tier1": 0}, err
			}
			bad, err := count(ctx, tx, `SELECT count(*) FROM ops_services s WHERE s.tier=1 AND s.escalation_policy_id IS NULL
				AND NOT EXISTS (SELECT 1 FROM alert_rules r WHERE r.service_id=s.id AND r.enabled AND r.escalation_policy_id IS NOT NULL)`)
			return passIf(bad == 0), fmt.Sprintf("%d of %d tier-1 service(s) page nobody", bad, total), map[string]any{"tier1": total, "uncovered": bad}, err
		}},
	{id: "OPS-2", title: "Severe incidents have a published postmortem within 14 days", category: "Incident response",
		maps: m("iso27001", "A.5.27", "soc2", "CC7.5", "nist-csf", "ID.IM-03", "nist-800-53", "IR-4", "cis", "17.8", "owasp-samm", "O-IM"),
		run: func(ctx context.Context, tx pgx.Tx, s *Service, t string) (string, string, map[string]any, error) {
			total, err := count(ctx, tx, `SELECT count(*) FROM incidents WHERE severity IN ('sev1','sev2') AND resolved_at IS NOT NULL AND resolved_at > now()-interval '180 days'
				AND resolved_at < now()-interval '14 days'`)
			if err != nil || total == 0 {
				return "not_applicable", "No severe incident resolved more than 14 days ago", map[string]any{}, err
			}
			bad, err := count(ctx, tx, `SELECT count(*) FROM incidents i WHERE i.severity IN ('sev1','sev2') AND i.resolved_at IS NOT NULL AND i.resolved_at > now()-interval '180 days'
				AND i.resolved_at < now()-interval '14 days' AND NOT EXISTS (SELECT 1 FROM postmortems p WHERE p.incident_id=i.id AND p.status='published')`)
			return passIf(bad == 0), fmt.Sprintf("%d of %d severe incident(s) have no published postmortem", bad, total), map[string]any{"severe": total, "missing": bad}, err
		}},
	{id: "OPS-3", title: "No overdue postmortem actions", category: "Incident response",
		maps: m("iso27001", "A.5.27", "soc2", "CC7.4", "nist-csf", "RS.MA-01", "owasp-samm", "O-IM"),
		run: func(ctx context.Context, tx pgx.Tx, s *Service, t string) (string, string, map[string]any, error) {
			n, err := count(ctx, tx, `SELECT count(*) FROM ops_tasks WHERE source='postmortem' AND status IN ('open','in_progress') AND due_at < now()`)
			return passIf(n == 0), fmt.Sprintf("%d overdue action(s)", n), map[string]any{"overdue": n}, err
		}},
	{id: "OPS-4", title: "Tier-1 services have SLOs", category: "Availability",
		maps: m("soc2", "A1.1", "iso27001", "A.8.6"),
		run: func(ctx context.Context, tx pgx.Tx, s *Service, t string) (string, string, map[string]any, error) {
			total, err := count(ctx, tx, `SELECT count(*) FROM ops_services WHERE tier=1`)
			if err != nil || total == 0 {
				return "not_applicable", "No tier-1 service registered", map[string]any{"tier1": 0}, err
			}
			bad, err := count(ctx, tx, `SELECT count(*) FROM ops_services s WHERE s.tier=1 AND NOT EXISTS (SELECT 1 FROM slos o WHERE o.service_id=s.id)`)
			return passIf(bad == 0), fmt.Sprintf("%d of %d tier-1 service(s) have no SLO", bad, total), map[string]any{"tier1": total, "without_slo": bad}, err
		}},
	{id: "EVD-1", title: "Stored evidence passes integrity checks", category: "Audit",
		maps: m("iso27001", "A.5.28", "soc2", "CC4.1", "nist-800-53", "AU-9"),
		run: func(ctx context.Context, tx pgx.Tx, s *Service, t string) (string, string, map[string]any, error) {
			rows, err := tx.Query(ctx, `SELECT blob_sha256 FROM evidence ORDER BY created_at DESC LIMIT 25`)
			if err != nil {
				return "", "", nil, err
			}
			shas, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil || len(shas) == 0 {
				return "not_applicable", "No evidence stored yet", map[string]any{}, err
			}
			bad := 0
			for _, sha := range shas {
				if _, err := s.Evidence.Store.Get(ctx, t, sha); err != nil {
					bad++
				}
			}
			return passIf(bad == 0), fmt.Sprintf("%d of the latest %d evidence blob(s) failed verification", bad, len(shas)), map[string]any{"sampled": len(shas), "failed": bad}, nil
		}},
	{id: "SEC-1", title: "Connection settings hold no inline credentials", category: "Secrets",
		maps: m("iso27001", "A.8.24", "soc2", "CC6.1", "nist-800-53", "SC-28", "cis", "3.11", "owasp-samm", "I-SD"),
		run: func(ctx context.Context, tx pgx.Tx, s *Service, t string) (string, string, map[string]any, error) {
			total, err := count(ctx, tx, `SELECT count(*) FROM connections WHERE retired_at IS NULL`)
			if err != nil {
				return "", "", nil, err
			}
			bad, err := count(ctx, tx, `SELECT count(*) FROM connections WHERE retired_at IS NULL AND config::text ~* '"(password|passwd|secret|token|api_key|apikey|private_key)"\s*:'`)
			return passIf(bad == 0), fmt.Sprintf("%d of %d connection(s) carry credential-like keys in plain settings", bad, total), map[string]any{"connections": total, "inline": bad}, err
		}},
}

// Controls describes every control and its mappings.
func Controls() []map[string]any {
	out := make([]map[string]any, 0, len(checks))
	for _, c := range checks {
		out = append(out, map[string]any{"id": c.id, "title": c.title, "category": c.category, "mappings": c.maps})
	}
	return out
}

// Evaluate runs every control check now in the tenant of tx (the posture view).
func (s *Service) Evaluate(ctx context.Context, tx pgx.Tx, tenantID string) ([]Result, error) {
	out := make([]Result, 0, len(checks))
	for _, c := range checks {
		if _, err := tx.Exec(ctx, `SAVEPOINT chk`); err != nil {
			return nil, err
		}
		st, detail, facts, err := c.run(ctx, tx, s, tenantID)
		if err != nil {
			if _, rerr := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT chk`); rerr != nil {
				return nil, rerr
			}
			st, detail, facts = "unknown", "Check could not run: "+err.Error(), map[string]any{}
		} else if _, err := tx.Exec(ctx, `RELEASE SAVEPOINT chk`); err != nil {
			return nil, err
		}
		if facts == nil {
			facts = map[string]any{}
		}
		out = append(out, Result{Control: c.id, Title: c.title, Category: c.category, Status: st, Detail: detail, Facts: facts, Mappings: c.maps})
	}
	return out, nil
}

// Summary counts results.
type Summary struct {
	Pass          int     `json:"pass"`
	Fail          int     `json:"fail"`
	NotApplicable int     `json:"not_applicable"`
	Unknown       int     `json:"unknown"`
	Score         float64 `json:"score"` // pass / (pass + fail + unknown), percent
}

func summarize(rs []Result) Summary {
	var s Summary
	for _, r := range rs {
		switch r.Status {
		case "pass":
			s.Pass++
		case "fail":
			s.Fail++
		case "not_applicable":
			s.NotApplicable++
		default:
			s.Unknown++
		}
	}
	if d := s.Pass + s.Fail + s.Unknown; d > 0 {
		s.Score = float64(int(float64(s.Pass)*1000/float64(d))) / 10
	}
	return s
}

// Posture is the live control state.
type Posture struct {
	Summary Summary   `json:"summary"`
	Results []Result  `json:"results"`
	At      time.Time `json:"at"`
}

// Posture evaluates controls without storing anything.
func (s *Service) Posture(ctx context.Context, tx pgx.Tx, tenantID string) (*Posture, error) {
	rs, err := s.Evaluate(ctx, tx, tenantID)
	if err != nil {
		return nil, err
	}
	return &Posture{Summary: summarize(rs), Results: rs, At: time.Now().UTC()}, nil
}

// Assessment is a stored, evidenced evaluation.
type Assessment struct {
	ID          string    `json:"id"`
	Summary     Summary   `json:"summary"`
	Results     []Result  `json:"results,omitempty"`
	EvidenceID  *string   `json:"evidence_id,omitempty"`
	RequestedBy string    `json:"requested_by"`
	CreatedAt   time.Time `json:"created_at"`
	Regressions []string  `json:"regressions,omitempty"`
}

// Assess evaluates every control, stores the results with a hashed evidence bundle, and turns
// controls that newly fail into alerts (resolving alerts for controls that pass again).
func (s *Service) Assess(ctx context.Context, tx pgx.Tx, tenantID, cellID, actor string) (*Assessment, error) {
	rs, err := s.Evaluate(ctx, tx, tenantID)
	if err != nil {
		return nil, err
	}
	sum := summarize(rs)
	prev := map[string]string{}
	if last, err := s.latest(ctx, tx); err == nil {
		for _, r := range last.Results {
			prev[r.Control] = r.Status
		}
	} else if err != db.ErrNotFound {
		return nil, err
	}
	b := &evidence.Bundle{Subject: "compliance:" + tenantID, Kind: "compliance_assessment", CreatedAt: time.Now().UTC(), Summary: map[string]any{
		"pass": sum.Pass, "fail": sum.Fail, "not_applicable": sum.NotApplicable, "unknown": sum.Unknown, "score": sum.Score}}
	for _, r := range rs {
		it, err := evidence.NewItem(r.Control, r)
		if err != nil {
			return nil, err
		}
		b.Items = append(b.Items, it)
	}
	fw, err := evidence.NewItem("framework_coverage", Coverage(rs))
	if err != nil {
		return nil, err
	}
	b.Items = append(b.Items, fw)
	rec, err := s.Evidence.Save(ctx, tx, tenantID, cellID, b)
	if err != nil {
		return nil, err
	}
	id := ids.New()
	if _, err := tx.Exec(ctx, `INSERT INTO compliance_assessments(id,tenant_id,cell_id,results,summary,evidence_id,requested_by) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		id, tenantID, cellID, rs, sum, rec.ID, actor); err != nil {
		return nil, err
	}
	a := &Assessment{ID: id, Summary: sum, Results: rs, EvidenceID: &rec.ID, RequestedBy: actor, CreatedAt: time.Now().UTC()}
	for _, r := range rs {
		fp := "compliance:" + r.Control
		switch {
		case r.Status == "fail" && prev[r.Control] != "fail":
			if prev[r.Control] == "pass" {
				a.Regressions = append(a.Regressions, r.Control)
			}
			if s.Ops != nil {
				if _, err := s.Ops.Ingest(ctx, tx, tenantID, cellID, "system:compliance", ops.AlertInput{Fingerprint: fp, Source: "compliance", Severity: "high",
					Title: "Control failing: " + r.Control + " " + r.Title, Summary: r.Detail, Labels: map[string]string{"kind": "control", "control": r.Control}}); err != nil {
					return nil, err
				}
			}
		case r.Status != "fail" && prev[r.Control] == "fail" && s.Ops != nil:
			if _, err := s.Ops.Ingest(ctx, tx, tenantID, cellID, "system:compliance", ops.AlertInput{Fingerprint: fp, Source: "compliance",
				Title: "Control failing: " + r.Control + " " + r.Title, Status: "resolved"}); err != nil {
				return nil, err
			}
		}
	}
	if err := record(ctx, tx, tenantID, cellID, actor, "compliance.assessed", "compliance_assessment:"+id, map[string]any{"pass": sum.Pass, "fail": sum.Fail,
		"score": sum.Score, "evidence_id": rec.ID, "regressions": a.Regressions}); err != nil {
		return nil, err
	}
	return a, nil
}

func (s *Service) latest(ctx context.Context, tx pgx.Tx) (*Assessment, error) {
	var id string
	if err := tx.QueryRow(ctx, `SELECT id::text FROM compliance_assessments ORDER BY created_at DESC LIMIT 1`).Scan(&id); err != nil {
		return nil, db.NotFound(err)
	}
	return s.GetAssessment(ctx, tx, id)
}

// GetAssessment loads an assessment with results.
func (s *Service) GetAssessment(ctx context.Context, tx pgx.Tx, id string) (*Assessment, error) {
	if !ids.Valid(id) {
		return nil, db.ErrNotFound
	}
	a := &Assessment{}
	err := tx.QueryRow(ctx, `SELECT id,summary,results,evidence_id::text,requested_by,created_at FROM compliance_assessments WHERE id=$1`, id).
		Scan(&a.ID, &a.Summary, &a.Results, &a.EvidenceID, &a.RequestedBy, &a.CreatedAt)
	return a, db.NotFound(err)
}

// Assessments lists assessments (summaries only), newest first.
func (s *Service) Assessments(ctx context.Context, tx pgx.Tx, before string, limit int) ([]Assessment, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := tx.Query(ctx, `SELECT id,summary,evidence_id::text,requested_by,created_at FROM compliance_assessments WHERE ($2='' OR (created_at,id) < (SELECT created_at,id FROM compliance_assessments WHERE id=nullif($2,'')::uuid)) ORDER BY created_at DESC, id DESC LIMIT $1`, limit, before)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Assessment, error) {
		var a Assessment
		return a, r.Scan(&a.ID, &a.Summary, &a.EvidenceID, &a.RequestedBy, &a.CreatedAt)
	})
	if out == nil {
		out = []Assessment{}
	}
	return out, err
}

// ClauseStatus is one framework requirement with the controls that evidence it.
type ClauseStatus struct {
	Clause   string            `json:"clause"`
	Title    string            `json:"title"`
	Status   string            `json:"status"` // pass | fail | unknown | not_applicable
	Controls map[string]string `json:"controls"`
}

// FrameworkCoverage is a framework's mapped requirements and their status.
type FrameworkCoverage struct {
	ID      string         `json:"id"`
	Name    string         `json:"name"`
	Version string         `json:"version"`
	Clauses []ClauseStatus `json:"clauses"`
	Counts  map[string]int `json:"counts"`
	Note    string         `json:"note"`
}

// Coverage maps control results onto every framework. A clause fails if any mapped control
// fails, is unknown if any is unknown, passes if any passes, else is not applicable.
func Coverage(rs []Result) []FrameworkCoverage {
	out := []FrameworkCoverage{}
	for _, f := range Frameworks {
		fc := FrameworkCoverage{ID: f.ID, Name: f.Name, Version: f.Version, Clauses: []ClauseStatus{}, Counts: map[string]int{},
			Note: "Shows where AETHERION produces supporting evidence for a requirement. It is not a certification; most requirements also need organizational controls."}
		byClause := map[string]*ClauseStatus{}
		for _, r := range rs {
			for _, mp := range r.Mappings {
				if mp.Framework != f.ID {
					continue
				}
				cs := byClause[mp.Clause]
				if cs == nil {
					cs = &ClauseStatus{Clause: mp.Clause, Title: f.Clauses[mp.Clause], Controls: map[string]string{}}
					byClause[mp.Clause] = cs
				}
				cs.Controls[r.Control] = r.Status
			}
		}
		for _, cs := range byClause {
			has := map[string]bool{}
			for _, st := range cs.Controls {
				has[st] = true
			}
			switch {
			case has["fail"]:
				cs.Status = "fail"
			case has["unknown"]:
				cs.Status = "unknown"
			case has["pass"]:
				cs.Status = "pass"
			default:
				cs.Status = "not_applicable"
			}
			fc.Counts[cs.Status]++
			fc.Clauses = append(fc.Clauses, *cs)
		}
		sort.Slice(fc.Clauses, func(i, j int) bool { return fc.Clauses[i].Clause < fc.Clauses[j].Clause })
		out = append(out, fc)
	}
	return out
}

// FrameworkReport maps the latest assessment (or a live evaluation when none exists).
func (s *Service) FrameworkReport(ctx context.Context, tx pgx.Tx, tenantID string) (map[string]any, error) {
	a, err := s.latest(ctx, tx)
	source := "assessment"
	var rs []Result
	switch {
	case err == nil:
		rs = a.Results
	case err == db.ErrNotFound:
		source = "live"
		if rs, err = s.Evaluate(ctx, tx, tenantID); err != nil {
			return nil, err
		}
	default:
		return nil, err
	}
	out := map[string]any{"source": source, "frameworks": Coverage(rs)}
	if a != nil {
		out["assessment_id"], out["assessed_at"] = a.ID, a.CreatedAt
	}
	return out, nil
}

// Tick runs a daily assessment for every organization whose latest one is older than a day,
// so posture regressions surface as alerts without anyone asking (CAP-SEC-020).
func (s *Service) Tick(ctx context.Context) (int, error) {
	type org struct{ id, cell string }
	var due []org
	if err := s.DB.System(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT o.id::text, o.cell_id FROM organizations o WHERE coalesce((SELECT max(created_at) FROM compliance_assessments a WHERE a.tenant_id=o.id), 'epoch') < now()-interval '1 day' LIMIT 100`)
		if err != nil {
			return err
		}
		due, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (org, error) { var o org; return o, r.Scan(&o.id, &o.cell) })
		return err
	}); err != nil {
		return 0, err
	}
	n := 0
	for _, o := range due {
		if err := s.DB.InTenant(ctx, o.id, func(tx pgx.Tx) error {
			_, err := s.Assess(ctx, tx, o.id, o.cell, "system:compliance")
			return err
		}); err != nil {
			s.Log.Warn("scheduled assessment failed", "org", o.id, "err", err)
			continue
		}
		n++
	}
	return n, nil
}

// RunScheduler runs Tick every interval until ctx ends.
func (s *Service) RunScheduler(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = time.Hour
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if n, err := s.Tick(ctx); err != nil {
				s.Log.Warn("compliance tick failed", "err", err)
			} else if n > 0 {
				s.Log.Info("compliance assessments", "organizations", n)
			}
		}
	}
}
