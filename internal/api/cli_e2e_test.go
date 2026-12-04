package api_test

// End-to-end test of the aeth CLI (CAP-KRN-020): the real binary, built from cmd/aeth,
// driving a real control plane, worker and PostgreSQL through the public API only.

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestCLI(t *testing.T) {
	e := setup(t)
	dir := t.TempDir()
	bin := filepath.Join(dir, "aeth")
	build := exec.Command("go", "build", "-o", bin, "../../cmd/aeth")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build aeth: %v\n%s", err, out)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e.w.Cfg.PollInterval = 50 * time.Millisecond
	go e.w.Run(ctx)
	go e.srv.Dispatcher.Run(ctx, 50*time.Millisecond)

	env := append(os.Environ(), "AETH_CONFIG="+filepath.Join(dir, "cli.json"), "AETH_PASSWORD="+adminPass)
	run := func(want int, args ...string) string {
		t.Helper()
		c := exec.Command(bin, args...)
		c.Env = env
		c.Dir = dir
		out, err := c.CombinedOutput()
		code := 0
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		if code != want {
			t.Fatalf("aeth %s: exit %d (want %d)\n%s", strings.Join(args, " "), code, want, out)
		}
		return string(out)
	}
	expect := func(out string, subs ...string) {
		t.Helper()
		for _, s := range subs {
			if !strings.Contains(out, s) {
				t.Fatalf("output missing %q:\n%s", s, out)
			}
		}
	}

	// Without credentials the CLI fails cleanly.
	run(1, "--json", "orgs")
	expect(run(0, "login", "--url", e.ts.URL, "--email", adminEmail), "logged in as "+adminEmail, "organization: acme")
	expect(run(0, "context"), "acme")
	expect(run(0, "providers"), "simulated", "postgresql")
	expect(run(0, "connections", "create", "--provider", "simulated", "--name", "sim", "--discover"), "created; discovery run")
	var connID string
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		out := run(0, "connections")
		if strings.Contains(out, "connected") {
			connID = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`).FindString(out)
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if connID == "" {
		t.Fatal("connection never connected")
	}
	ents := run(0, "entities", "--type", "k8s.deployment")
	expect(ents, "k8s.deployment", "SIMULATED")
	entID := regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f-]{27}`).FindString(ents)
	expect(run(0, "entity", entID), "k8s.deployment")
	expect(run(0, "impact", entID), "")
	expect(run(0, "govern", entID, "--owner", "team:search", "--class", "confidential", "--residency", "EU"), "owner team:search", "class confidential (governed)", "residency=EU")
	expect(run(0, "health"), "graph health", "sim")
	expect(run(0, "drift"), "ENTITY")

	out := run(0, "changes", "create", "--connection", connID, "--op", "simulated.scale_deployment", "--param", "deployment=search", "--param", "replicas=3", "--env", "development", "--wait")
	expect(out, "succeeded")
	expect(run(0, "changes"), "simulated.scale_deployment", "succeeded")
	expect(run(0, "ledger", "verify"), "ledger valid")
	expect(run(0, "ledger"), "verifying -> succeeded")
	expect(run(0, "audit", "verify"), "valid")
	evs := run(0, "evidence")
	evID := regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f-]{27}`).FindString(evs)
	expect(run(0, "evidence", "download", evID, "-o", "ev.json"), "ev.json")
	expect(run(0, "evidence", "verify", "ev.json"), "all items verified")
	expect(run(0, "deadletters"), "JOB")
	expect(run(0, "diagnostics", "-o", "diag.json"), "diag.json", "no secrets")
	b, _ := os.ReadFile(filepath.Join(dir, "diag.json"))
	if strings.Contains(string(b), workerTok) || !strings.Contains(string(b), "aetherion.diagnostics/v1") {
		t.Fatal("diagnostics file")
	}
	expect(run(0, "retention", "set", "restricted", "30"), "restricted history kept 30 days")
	expect(run(0, "retention"), "restricted")
	// Cost and budgets.
	csv := "key,period_start,period_end,amount,team\nr1,2026-01-05,2026-01-06,40.5,search\nr2,bad,2026-01-06,1,x\n"
	if err := os.WriteFile(filepath.Join(dir, "bill.csv"), []byte(csv), 0o600); err != nil {
		t.Fatal(err)
	}
	expect(run(0, "costs", "import", "--source", "bill", "--currency", "EUR", "bill.csv"), "1 new, 0 updated, 1 rejected", "row 3")
	expect(run(0, "costs", "report", "--by", "team", "--from", "2026-01-01", "--to", "2026-02-01"), "search", "40.50", "never added together")
	expect(run(0, "rates", "set", "simulated", "simulated.scale_deployment", "99", "EUR"), "rate saved")
	expect(run(0, "rates"), "simulated.scale_deployment", "99.00 EUR")
	expect(run(0, "budgets", "create", "Org", "--amount", "1000", "--currency", "EUR"), "budget", "created")
	expect(run(0, "budgets"), "Org", "org:organisation")
	expect(run(0, "costs", "waste"), "FINDING")
	expect(run(0, "costs", "recs", "refresh"), "opened")
	// Backups: coverage and an empty report work without a database connection.
	expect(run(0, "backups", "coverage"), "CONNECTION", "unsupported")
	expect(run(0, "backups", "report"), "POLICY")
	expect(run(0, "backups", "policies"), "NAME")
	run(1, "backups", "run", "--connection", "nope", "--schemas", "shop")
	expect(run(0, "migrations", "modes"), "offline", "supported", "full_load_cdc")
	expect(run(0, "migrations"), "NAME")
	expect(run(0, "alerts", "send", "Disk", "almost", "full", "--severity", "high", "--label", "team=infra"), "alert created")
	expect(run(0, "alerts", "send", "Disk", "almost", "full", "--severity", "high", "--label", "team=infra"), "alert deduplicated")
	expect(run(0, "alerts", "--status", "firing"), "Disk almost full", "high")
	expect(run(0, "incidents", "open", "Checkout", "slow", "--sev", "sev3"), "incident #1 opened")
	expect(run(0, "incidents", "--open"), "Checkout slow", "triggered")
	expect(run(0, "oncall"), "SCHEDULE")
	expect(run(0, "ops", "health"), "SERVICE")
	expect(run(0, "audit", "anchor", "TICKET-1"), "anchored seq")
	exp := filepath.Join(t.TempDir(), "audit.jsonl")
	expect(run(0, "audit", "export", exp), "entries", "signed by")
	expect(run(0, "audit", "verify-export", exp), "valid:")
	expect(run(0, "compliance", "posture"), "AUD-1", "score")
	expect(run(0, "compliance", "frameworks", "soc2"), "CC8.1", "not certification")
	// Identity and administration.
	expect(run(0, "settings", "set", "--max-token-ttl", "30"), "settings saved")
	expect(run(0, "settings"), "max token TTL (days):       30")
	expect(run(0, "sa", "create", "deployer", "operator", "release", "pipeline"), "service account", "(operator)")
	sas := run(0, "sa")
	expect(sas, "deployer", "operator", "active")
	saID := regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f-]{27}`).FindString(sas)
	expect(run(0, "sa", "token", saID, "ci", "read", "7"), "aet_", "not shown again")
	run(1, "sa", "token", saID, "ci2", "read", "60")
	expect(run(0, "delegate", "--ttl", "120", "inventory:read", "one", "report"), "aet_")
	expect(run(0, "sessions"), "(this)")
	expect(run(0, "members"), adminEmail, "owner")
	expect(run(0, "inbox"), "unread")
	rv := run(0, "reviews", "start", "Quarterly")
	expect(rv, "started with")
	rvID := regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f-]{27}`).FindString(rv)
	expect(run(0, "reviews", "show", rvID), "service_account", "deployer")
	expect(run(0, "reviews"), "Quarterly", "open")
	expect(run(0, "sa", "disable", saID, "rotated"), "disabled")
	expect(run(0, "connections", "rename", connID, "sim-main"), "renamed")
	expect(run(0, "connections", "retire", connID, "decommissioned"), "retired")
	expect(run(0, "connections"), "sim-main", "retired")
	// API errors surface with their code and a non-zero exit.
	expect(run(1, "changes", "show", "00000000-0000-0000-0000-000000000000"), "not_found")
	expect(run(0, "logout"), "")
	run(1, "orgs")
}
