package nexus

import (
	"context"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/pkg/provider"
)

// Change Intelligence (CAP-NEX-005..009): five analyses computed for every planned change, each
// with its output level, evidence, assumptions and unknowns. They inform reviewers; policy
// decides.

// IntelRulesVersion identifies the rule set.
const IntelRulesVersion = "aether.intel.v1"

// Finding is one observation of an analysis.
type Finding struct {
	Severity string `json:"severity"` // info | low | medium | high
	Code     string `json:"code"`
	Message  string `json:"message"`
}

// Section is the common shape of an analysis.
type Section struct {
	Level       string    `json:"level"`
	Summary     string    `json:"summary"`
	Findings    []Finding `json:"findings"`
	Evidence    []string  `json:"evidence"`
	Assumptions []string  `json:"assumptions"`
	Unknowns    []Unknown `json:"unknowns"`
}

func (s *Section) add(sev, code, msg string) {
	s.Findings = append(s.Findings, Finding{sev, code, msg})
}

// Severity is the highest finding severity.
func (s *Section) Severity() string {
	order := map[string]int{"": 0, "info": 1, "low": 2, "medium": 3, "high": 4}
	max := ""
	for _, f := range s.Findings {
		if order[f.Severity] > order[max] {
			max = f.Severity
		}
	}
	return max
}

// CostImpact adds amounts to the section.
type CostImpact struct {
	Section
	Currency       string   `json:"currency,omitempty"`
	MonthlyCurrent *float64 `json:"monthly_current,omitempty"`
	MonthlyDelta   *float64 `json:"monthly_delta,omitempty"`
	CapacityChange string   `json:"capacity_change,omitempty"`
}

// Downtime is an estimate with a range.
type Downtime struct {
	Section
	Expected          string `json:"expected"` // none | partial | brief | full | permanent | unknown
	MinSeconds        *int64 `json:"min_seconds,omitempty"`
	MaxSeconds        *int64 `json:"max_seconds,omitempty"`
	HistoricalSamples int    `json:"historical_samples"`
	ApplyP50Seconds   *int64 `json:"apply_p50_seconds,omitempty"`
	ApplyP90Seconds   *int64 `json:"apply_p90_seconds,omitempty"`
}

// Recovery says whether and how the change can be undone.
type Recovery struct {
	Section
	Feasibility    string     `json:"feasibility"` // trivial | reversible | from_backup | not_recoverable | unknown
	Rollback       string     `json:"rollback"`
	LatestBackupAt *time.Time `json:"latest_backup_at,omitempty"`
}

// Intelligence is the full report.
type Intelligence struct {
	RulesVersion  string     `json:"rules_version"`
	Compatibility Section    `json:"compatibility"`
	Security      Section    `json:"security"`
	Cost          CostImpact `json:"cost"`
	Downtime      Downtime   `json:"downtime"`
	Recovery      Recovery   `json:"recovery"`
	ComputedAt    time.Time  `json:"computed_at"`
}

// IntelInput is what the analyses look at.
type IntelInput struct {
	TenantID     string
	ConnectionID string
	Provider     string
	Op           provider.OperationSpec
	Plan         provider.Plan
	Params       map[string]any
	Environment  string
	TargetID     string
	Impact       *Impact
	Restricted   int
}

// Analyze computes the report. Database reads are best-effort: missing data becomes an unknown.
func Analyze(ctx context.Context, tx pgx.Tx, in IntelInput) *Intelligence {
	var attrs map[string]any
	if in.TargetID != "" {
		_ = tx.QueryRow(ctx, `SELECT attrs FROM entities WHERE id=$1`, in.TargetID).Scan(&attrs)
	}
	r := &Intelligence{RulesVersion: IntelRulesVersion, ComputedAt: time.Now().UTC()}
	r.Compatibility = Compatibility(in, attrs)
	r.Security = SecurityImpact(in)
	r.Cost = costImpact(ctx, tx, in)
	r.Downtime = downtime(ctx, tx, in)
	r.Recovery = recovery(ctx, tx, in)
	return r
}

// ---- compatibility ----

var verRe = regexp.MustCompile(`^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?`)

type version struct{ major, minor, patch int }

func parseVersion(s string) (version, bool) {
	m := verRe.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return version{}, false
	}
	a, _ := strconv.Atoi(m[1])
	b, _ := strconv.Atoi(m[2])
	c, _ := strconv.Atoi(m[3])
	return version{a, b, c}, true
}

func (v version) less(o version) bool {
	if v.major != o.major {
		return v.major < o.major
	}
	if v.minor != o.minor {
		return v.minor < o.minor
	}
	return v.patch < o.patch
}

type versionChange struct{ name, from, to string }

// versionChanges finds current/desired version pairs in the plan facts, and the target's
// recorded version against a requested version parameter.
func versionChanges(in IntelInput, attrs map[string]any) []versionChange {
	var out []versionChange
	facts := in.Plan.Facts
	for k, v := range facts {
		if !strings.HasPrefix(k, "current_") || !strings.Contains(k, "version") {
			continue
		}
		base := strings.TrimPrefix(k, "current_")
		for _, p := range []string{"desired_", "target_", "new_"} {
			if w, ok := facts[p+base]; ok {
				out = append(out, versionChange{base, fmt.Sprint(v), fmt.Sprint(w)})
			}
		}
	}
	if want := provider.StringParam(in.Params, "version"); want != "" {
		for _, k := range []string{"version", "server_version", "pg_version", "kubernetes_version", "chart_version"} {
			if cur, ok := attrs[k]; ok && fmt.Sprint(cur) != "" {
				out = append(out, versionChange{k, fmt.Sprint(cur), want})
				break
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

// Compatibility applies version rules to the change.
func Compatibility(in IntelInput, attrs map[string]any) Section {
	s := Section{Level: LevelDeterministic, Findings: []Finding{}, Evidence: []string{}, Assumptions: []string{}, Unknowns: []Unknown{}}
	changes := versionChanges(in, attrs)
	if len(changes) == 0 {
		s.Summary = "no version change in the plan"
		s.add("info", "no_version_change", s.Summary)
		return s
	}
	kube := in.Provider == "kubernetes" || in.Provider == "helm"
	for _, c := range changes {
		s.Evidence = append(s.Evidence, fmt.Sprintf("%s: %s -> %s", c.name, c.from, c.to))
		from, ok1 := parseVersion(c.from)
		to, ok2 := parseVersion(c.to)
		if !ok1 || !ok2 {
			s.Unknowns = append(s.Unknowns, Unknown{Question: fmt.Sprintf("Is %s %q compatible with %q?", c.name, c.from, c.to), ResolvedBy: "use semantic versions so the rules can compare them"})
			continue
		}
		switch {
		case to.less(from):
			s.add("high", "downgrade", fmt.Sprintf("%s goes down from %s to %s: data formats and APIs are often not backward compatible", c.name, c.from, c.to))
		case to.major-from.major > 1:
			s.add("high", "skips_major", fmt.Sprintf("%s skips %d major versions (%s -> %s); upgrade one major version at a time", c.name, to.major-from.major-1, c.from, c.to))
		case to.major-from.major == 1:
			sev := "medium"
			msg := fmt.Sprintf("major upgrade of %s (%s -> %s): review the breaking changes", c.name, c.from, c.to)
			if strings.Contains(c.name, "pg") || in.Provider == "postgres" {
				msg += "; PostgreSQL major upgrades need pg_upgrade or dump and restore, and every extension must exist for the new major"
			}
			s.add(sev, "major_upgrade", msg)
		case kube && strings.Contains(c.name, "kubernetes") && to.minor-from.minor > 1:
			s.add("high", "kubernetes_skew", fmt.Sprintf("Kubernetes is upgraded one minor version at a time (%s -> %s skips %d)", c.from, c.to, to.minor-from.minor-1))
		case to.major == 0 && to.minor != from.minor:
			s.add("medium", "pre1_minor", fmt.Sprintf("%s %s -> %s: before 1.0 a minor version may break compatibility", c.name, c.from, c.to))
		default:
			s.add("low", "compatible_upgrade", fmt.Sprintf("%s %s -> %s stays within a major version", c.name, c.from, c.to))
		}
	}
	if in.Impact != nil && len(in.Impact.Impacted) > 0 && (s.Severity() == "high" || s.Severity() == "medium") {
		s.Unknowns = append(s.Unknowns, Unknown{Question: fmt.Sprintf("Do the %d dependents in the blast radius support the new version?", len(in.Impact.Impacted)),
			ResolvedBy: "record supported versions on the dependents, or rehearse the change in an ephemeral environment"})
	}
	s.Assumptions = append(s.Assumptions, "semantic versioning: a major version change may break compatibility, a minor or patch change should not")
	s.Summary = fmt.Sprintf("%d version change(s); highest concern: %s", len(changes), s.Severity())
	return s
}

// ---- security impact ----

var secRules = []struct {
	code, severity, message string
	words                   []string
}{
	{"access_change", "high", "changes who can access what (roles, grants, permissions or users)", []string{"role", "rbac", "grant", "permission", "iam", "acl", "user", "privilege"}},
	{"network_control", "high", "changes network controls (firewall, network policy, security group or egress)", []string{"firewall", "networkpolicy", "network_policy", "security_group", "egress"}},
	{"exposure", "medium", "may expose a service beyond its network (public address, load balancer, node port, ingress or published port)", []string{"public", "loadbalancer", "nodeport", "ingress", "0.0.0.0", "publish", "expose"}},
	{"secret_material", "medium", "touches secret material (secrets, credentials, passwords, tokens or certificates)", []string{"secret", "credential", "password", "token", "certificate", "tls"}},
	{"encryption", "medium", "touches encryption settings", []string{"encrypt", "kms", "cipher"}},
}

// SecurityImpact applies keyword rules to the operation and plan, and reads the blast radius.
func SecurityImpact(in IntelInput) Section {
	s := Section{Level: LevelDeterministic, Findings: []Finding{}, Evidence: []string{}, Unknowns: []Unknown{},
		Assumptions: []string{"rule-based screening of the operation, plan and parameters; it is not a security review"}}
	var text strings.Builder
	text.WriteString(strings.ToLower(in.Op.Name + " " + in.Op.Title + " "))
	for _, c := range in.Plan.Changes {
		text.WriteString(strings.ToLower(c.Type + " " + c.Action + " " + c.Detail + " "))
	}
	for k, v := range in.Params {
		if k == "ports" && fmt.Sprint(v) != "" && fmt.Sprint(v) != "map[]" && fmt.Sprint(v) != "[]" {
			text.WriteString(" publish ")
		}
		text.WriteString(strings.ToLower(k) + " ")
	}
	t := strings.ReplaceAll(text.String(), "-", "_")
	for _, r := range secRules {
		for _, w := range r.words {
			if strings.Contains(t, w) {
				s.add(r.severity, r.code, r.message)
				s.Evidence = append(s.Evidence, fmt.Sprintf("%s: matched %q", r.code, w))
				break
			}
		}
	}
	if in.Op.Destructive {
		s.add("high", "data_loss", "destructive operation: data or resources are deleted")
	}
	if in.Restricted > 0 {
		s.add("high", "restricted_in_blast_radius", fmt.Sprintf("%d restricted-classification entit%s in the blast radius", in.Restricted, map[bool]string{true: "y", false: "ies"}[in.Restricted == 1]))
	}
	if in.Environment == "production" && len(s.Findings) > 0 {
		s.add("medium", "production", "the findings above apply to production")
	}
	if in.Impact == nil || in.Impact.Level == LevelUnknown {
		s.Unknowns = append(s.Unknowns, Unknown{Question: "Which classified data sits behind the target?", ResolvedBy: "discover the connection and classify its entities"})
	}
	if len(s.Findings) == 0 {
		s.Summary = "no security-relevant pattern found"
		s.add("info", "none", s.Summary)
	} else {
		s.Summary = fmt.Sprintf("%d finding(s); highest: %s", len(s.Findings), s.Severity())
	}
	return s
}

// ---- cost and capacity ----

func num(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case string:
		f, err := strconv.ParseFloat(x, 64)
		return f, err == nil
	}
	return 0, false
}

func round2(f float64) *float64 { r := math.Round(f*100) / 100; return &r }

func costImpact(ctx context.Context, tx pgx.Tx, in IntelInput) CostImpact {
	c := CostImpact{Section: Section{Level: LevelEstimate, Findings: []Finding{}, Evidence: []string{}, Assumptions: []string{}, Unknowns: []Unknown{}}}
	cur, curOK := num(in.Plan.Facts["current_replicas"])
	des, desOK := num(in.Plan.Facts["desired_replicas"])
	if curOK && desOK && cur != des {
		c.CapacityChange = fmt.Sprintf("replicas %v -> %v (%+v)", cur, des, des-cur)
		sev := "low"
		if des == 0 {
			sev = "high"
		}
		c.add(sev, "capacity", "capacity changes: "+c.CapacityChange)
	}
	if in.TargetID != "" {
		var amount *float64
		var currency *string
		_ = tx.QueryRow(ctx, `SELECT sum(amount)::float8, min(currency) FROM cost_records WHERE tenant_id=$1 AND entity_id=$2 AND kind='actual' AND period_start >= now() - interval '30 days'`,
			in.TenantID, in.TargetID).Scan(&amount, &currency)
		if amount != nil && currency != nil {
			c.MonthlyCurrent, c.Currency = round2(*amount), *currency
			c.Evidence = append(c.Evidence, fmt.Sprintf("actual cost of the target over the last 30 days: %.2f %s", *amount, *currency))
			switch {
			case in.Op.Destructive || (len(in.Plan.Changes) > 0 && in.Plan.Changes[0].Action == "delete"):
				c.MonthlyDelta = round2(-*amount)
				c.Assumptions = append(c.Assumptions, "deleting the target stops its whole cost")
			case curOK && desOK && cur > 0:
				c.MonthlyDelta = round2(*amount * (des - cur) / cur)
				c.Assumptions = append(c.Assumptions, "cost scales linearly with replicas")
			}
		}
	}
	if c.MonthlyDelta == nil && len(in.Plan.Changes) > 0 && in.Plan.Changes[0].Action == "create" {
		var monthly float64
		var currency string
		if err := tx.QueryRow(ctx, `SELECT monthly::float8, currency FROM cost_rates WHERE tenant_id=$1 AND provider=$2 AND operation=$3`,
			in.TenantID, in.Provider, in.Op.Name).Scan(&monthly, &currency); err == nil {
			c.MonthlyDelta, c.Currency = round2(monthly), currency
			c.Evidence = append(c.Evidence, fmt.Sprintf("rate card for %s: %.2f %s per month", in.Op.Name, monthly, currency))
		}
	}
	switch {
	case in.Plan.Noop:
		c.Level, c.Summary = LevelDeterministic, "no change, no cost impact"
		zero := 0.0
		c.MonthlyDelta = &zero
	case c.MonthlyDelta != nil:
		c.Summary = fmt.Sprintf("estimated monthly change %+.2f %s", *c.MonthlyDelta, c.Currency)
		sev := "info"
		if c.MonthlyCurrent != nil && *c.MonthlyCurrent > 0 && math.Abs(*c.MonthlyDelta) / *c.MonthlyCurrent >= 0.5 {
			sev = "medium"
		}
		c.add(sev, "cost_delta", c.Summary)
	default:
		c.Level, c.Summary = LevelUnknown, "cost impact unknown"
		c.Unknowns = append(c.Unknowns, Unknown{Question: "What does the target cost?", ResolvedBy: "import cost data attributed to the target, or add a rate card for the operation"})
	}
	return c
}

// ---- downtime ----

func i64(v int64) *int64 { return &v }

func downtime(ctx context.Context, tx pgx.Tx, in IntelInput) Downtime {
	d := Downtime{Section: Section{Level: LevelEstimate, Findings: []Finding{}, Evidence: []string{}, Assumptions: []string{}, Unknowns: []Unknown{}}}
	name := strings.ToLower(in.Op.Name)
	action := ""
	if len(in.Plan.Changes) > 0 {
		action = in.Plan.Changes[0].Action
	}
	cur, curOK := num(in.Plan.Facts["current_replicas"])
	des, desOK := num(in.Plan.Facts["desired_replicas"])
	switch {
	case in.Plan.Noop:
		d.Expected, d.MinSeconds, d.MaxSeconds, d.Level = "none", i64(0), i64(0), LevelDeterministic
	case in.Op.Destructive || action == "delete":
		d.Expected = "permanent"
		d.add("high", "permanent", "the target stops existing; anything depending on it fails until it is recreated")
	case curOK && desOK && des == 0:
		d.Expected = "full"
		d.add("high", "scale_to_zero", "scaling to zero stops the service until it is scaled up again")
	case curOK && desOK && des < cur:
		d.Expected, d.MinSeconds, d.MaxSeconds = "partial", i64(0), i64(0)
		d.add("low", "less_capacity", fmt.Sprintf("no outage expected, but capacity drops from %v to %v replicas", cur, des))
	case curOK && desOK && des > cur, action == "create":
		d.Expected, d.MinSeconds, d.MaxSeconds = "none", i64(0), i64(0)
	case strings.Contains(name, "restart") || strings.Contains(name, "reboot") || strings.Contains(name, "rollout"):
		d.Expected, d.MinSeconds, d.MaxSeconds = "brief", i64(5), i64(120)
		d.add("medium", "restart", "the target restarts: expect a short interruption unless it runs more than one instance")
	case strings.Contains(name, "upgrade") || strings.Contains(name, "migrat") || strings.Contains(name, "backup"):
		d.Expected, d.MinSeconds, d.MaxSeconds = "brief", i64(0), i64(600)
		d.add("medium", "upgrade", "upgrades and migrations can lock or restart the target")
	default:
		d.Expected = "unknown"
	}
	// Observed apply durations of the same operation on the same connection.
	rows, err := tx.Query(ctx, `
		SELECT extract(epoch FROM d.at - e.at)::bigint
		  FROM change_requests c
		  JOIN change_events e ON e.change_id=c.id AND e.to_status='executing'
		  JOIN change_events d ON d.change_id=c.id AND d.to_status='executed'
		 WHERE c.tenant_id=$1 AND c.connection_id=$2 AND c.operation=$3 AND c.status='succeeded'
		 ORDER BY c.created_at DESC LIMIT 50`, in.TenantID, in.ConnectionID, in.Op.Name)
	if err == nil {
		var ds []int64
		for rows.Next() {
			var s int64
			if rows.Scan(&s) == nil {
				ds = append(ds, s)
			}
		}
		rows.Close()
		if rows.Err() == nil && len(ds) > 0 {
			sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
			p := func(q float64) int64 { return ds[int(math.Ceil(q*float64(len(ds))))-1] }
			d.HistoricalSamples, d.ApplyP50Seconds, d.ApplyP90Seconds = len(ds), i64(p(0.5)), i64(p(0.9))
			d.Evidence = append(d.Evidence, fmt.Sprintf("%d earlier successful run(s) of %s on this connection: apply took p50 %ds, p90 %ds", len(ds), in.Op.Name, p(0.5), p(0.9)))
			if d.Expected == "brief" && d.MaxSeconds != nil && p(0.9) > *d.MaxSeconds {
				d.MaxSeconds = i64(p(0.9))
				d.Assumptions = append(d.Assumptions, "the upper bound is raised to the observed p90 apply time")
			}
		}
	}
	if d.HistoricalSamples == 0 && d.Expected != "none" {
		d.Unknowns = append(d.Unknowns, Unknown{Question: "How long does this operation take here?", ResolvedBy: "the estimate tightens after the first successful runs on this connection"})
	}
	if d.Expected == "unknown" {
		d.Level = LevelUnknown
		d.Unknowns = append(d.Unknowns, Unknown{Question: "Does this operation interrupt the target?", ResolvedBy: "rehearse it, or check the provider's documentation"})
	}
	d.Assumptions = append(d.Assumptions, "ranges come from the kind of operation; they do not account for load or the target's own redundancy")
	switch {
	case d.MinSeconds != nil && d.MaxSeconds != nil:
		d.Summary = fmt.Sprintf("%s: %d to %d seconds", d.Expected, *d.MinSeconds, *d.MaxSeconds)
	default:
		d.Summary = d.Expected
	}
	return d
}

// ---- recovery feasibility ----

func recovery(ctx context.Context, tx pgx.Tx, in IntelInput) Recovery {
	var lastBackup *time.Time
	_ = tx.QueryRow(ctx, `SELECT max(coalesce(verified_at, completed_at)) FROM backups WHERE tenant_id=$1 AND connection_id=$2 AND status IN ('completed','verified')`,
		in.TenantID, in.ConnectionID).Scan(&lastBackup)
	return RecoveryFeasibility(in, lastBackup)
}

// RecoveryFeasibility decides how the change can be undone, given the latest backup of the
// connection (nil when there is none).
func RecoveryFeasibility(in IntelInput, lastBackup *time.Time) Recovery {
	r := Recovery{Section: Section{Level: LevelDeterministic, Findings: []Finding{}, Evidence: []string{}, Assumptions: []string{}, Unknowns: []Unknown{}}, Rollback: in.Op.Rollback}
	r.LatestBackupAt = lastBackup
	rb := strings.ToLower(in.Op.Rollback)
	noUndo := rb == "" || strings.HasPrefix(rb, "none") || strings.Contains(rb, "cannot") || strings.Contains(rb, "not reversible")
	switch {
	case in.Plan.Noop:
		r.Feasibility, r.Summary = "trivial", "nothing changes"
	case in.Op.Destructive && lastBackup != nil && time.Since(*lastBackup) < 24*time.Hour:
		r.Feasibility = "from_backup"
		r.add("medium", "restore_needed", fmt.Sprintf("undoing needs a restore from the backup taken %s ago; changes after it are lost", time.Since(*lastBackup).Round(time.Minute)))
	case in.Op.Destructive && noUndo:
		r.Feasibility = "not_recoverable"
		r.add("high", "irreversible", "destructive and the provider declares no undo; no backup from the last 24 hours exists for this connection")
	case noUndo && !strings.HasPrefix(rb, "none needed"):
		r.Feasibility = "unknown"
		r.Unknowns = append(r.Unknowns, Unknown{Question: "How is this change undone?", ResolvedBy: "the provider declares no rollback for this operation"})
	default:
		r.Feasibility = "reversible"
		r.add("info", "rollback", "undo: "+in.Op.Rollback)
		if facts := in.Plan.Facts; facts != nil {
			if cur, ok := facts["current_replicas"]; ok {
				r.Evidence = append(r.Evidence, fmt.Sprintf("previous value recorded in the plan: replicas %v", cur))
			}
		}
	}
	if lastBackup != nil {
		r.Evidence = append(r.Evidence, "latest backup of this connection: "+lastBackup.UTC().Format(time.RFC3339))
	}
	if in.Op.Idempotent {
		r.Assumptions = append(r.Assumptions, "the operation is idempotent: re-applying after a partial failure is safe")
	}
	if r.Summary == "" {
		r.Summary = r.Feasibility
	}
	return r
}

// ---- rehearsal vs actual (CAP-NEX-013) ----

// Comparison sets what the plan and the intelligence report predicted against what happened.
type Comparison struct {
	Items      []ComparisonItem `json:"items"`
	Matched    int              `json:"matched"`
	Mismatched int              `json:"mismatched"`
	ComparedAt time.Time        `json:"compared_at"`
}

// ComparisonItem is one prediction and its outcome.
type ComparisonItem struct {
	Aspect    string `json:"aspect"`
	Predicted string `json:"predicted"`
	Actual    string `json:"actual"`
	Match     *bool  `json:"match"` // nil when the prediction could not be checked
}

// Compare checks the plan and intelligence against the verifier outcome and the observed apply time.
func Compare(plan provider.Plan, intel *Intelligence, outcome string, checksPassed, checksTotal int, applySeconds *int64) *Comparison {
	c := &Comparison{Items: []ComparisonItem{}, ComparedAt: time.Now().UTC()}
	add := func(aspect, pred, act string, m *bool) {
		c.Items = append(c.Items, ComparisonItem{aspect, pred, act, m})
		if m != nil {
			if *m {
				c.Matched++
			} else {
				c.Mismatched++
			}
		}
	}
	b := func(v bool) *bool { return &v }
	pred := "approximate plan"
	if plan.Exact {
		pred = "exact plan"
	}
	if plan.Noop {
		pred = "no change"
	}
	add("plan", fmt.Sprintf("%s, %d change(s)", pred, len(plan.Changes)), fmt.Sprintf("verifier: %s (%d of %d checks passed)", outcome, checksPassed, checksTotal),
		b(outcome == provider.Verified))
	if intel != nil && applySeconds != nil {
		d := intel.Downtime
		act := fmt.Sprintf("apply took %ds", *applySeconds)
		switch {
		case d.MinSeconds != nil && d.MaxSeconds != nil && *d.MaxSeconds > 0:
			add("duration", fmt.Sprintf("%s, %d to %ds", d.Expected, *d.MinSeconds, *d.MaxSeconds), act, b(*applySeconds <= *d.MaxSeconds))
		case d.ApplyP90Seconds != nil:
			add("duration", fmt.Sprintf("p90 of earlier runs %ds", *d.ApplyP90Seconds), act, b(*applySeconds <= *d.ApplyP90Seconds*2+1))
		default:
			add("duration", d.Expected, act, nil)
		}
	}
	if intel != nil {
		add("recovery", intel.Recovery.Feasibility, "not exercised: the change was not rolled back", nil)
	}
	return c
}
