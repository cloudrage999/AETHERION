// Command aeth is the AETHERION command-line interface. It uses only the public REST API.
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"golang.org/x/term"
)

var version = "0.1.0-dev"

type cliConfig struct {
	URL   string `json:"url"`
	Token string `json:"token"`
	Org   string `json:"org"`
}

func configPath() string {
	if p := os.Getenv("AETH_CONFIG"); p != "" {
		return p
	}
	dir, _ := os.UserConfigDir()
	return filepath.Join(dir, "aetherion", "cli.json")
}

func loadConfig() cliConfig {
	c := cliConfig{URL: "http://localhost:8080"}
	if b, err := os.ReadFile(configPath()); err == nil {
		_ = json.Unmarshal(b, &c)
	}
	if v := os.Getenv("AETH_URL"); v != "" {
		c.URL = v
	}
	if v := os.Getenv("AETH_TOKEN"); v != "" {
		c.Token = v
	}
	if v := os.Getenv("AETH_ORG"); v != "" {
		c.Org = v
	}
	return c
}

func saveConfig(c cliConfig) error {
	p := configPath()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(c, "", "  ")
	return os.WriteFile(p, b, 0o600)
}

var (
	cfg     cliConfig
	jsonOut bool
)

type apiErr struct {
	Status int
	Code   string
	Msg    string
}

func (e *apiErr) Error() string { return fmt.Sprintf("%s (%d): %s", e.Code, e.Status, e.Msg) }

func call(method, path string, body any, out any) error {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, strings.TrimRight(cfg.URL, "/")+path, rd)
	if err != nil {
		return err
	}
	if cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.Token)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "aeth/"+version)
	resp, err := (&http.Client{Timeout: 60 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		var e struct {
			Error struct{ Code, Message string } `json:"error"`
		}
		_ = json.Unmarshal(data, &e)
		return &apiErr{resp.StatusCode, e.Error.Code, e.Error.Message}
	}
	if out != nil && len(data) > 0 {
		if raw, ok := out.(*[]byte); ok {
			*raw = data
			return nil
		}
		return json.Unmarshal(data, out)
	}
	return nil
}

func org() string {
	if cfg.Org == "" {
		die("no organization selected: run `aeth context <org>`")
	}
	return "/api/v1/orgs/" + cfg.Org
}

func die(f string, a ...any) {
	fmt.Fprintf(os.Stderr, "aeth: "+f+"\n", a...)
	os.Exit(1)
}

func check(err error) {
	if err != nil {
		die("%v", err)
	}
}

func printJSON(v any) {
	b, _ := json.MarshalIndent(v, "", "  ")
	fmt.Println(string(b))
}

func table(headers []string, rows [][]string) {
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, strings.Join(headers, "\t"))
	for _, r := range rows {
		fmt.Fprintln(w, strings.Join(r, "\t"))
	}
	w.Flush()
}

func s(v any) string {
	switch x := v.(type) {
	case nil:
		return "-"
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(x)
	}
	b, _ := json.Marshal(v)
	return string(b)
}

func short(id any) string {
	x := s(id)
	if len(x) > 13 {
		return x[:8] + "…" + x[len(x)-4:]
	}
	return x
}

type kv map[string]any

func (m kv) String() string { return fmt.Sprint(map[string]any(m)) }
func (m kv) Set(v string) error {
	k, val, ok := strings.Cut(v, "=")
	if !ok {
		return errors.New("expected key=value")
	}
	switch {
	case val == "true" || val == "false":
		m[k] = val == "true"
	case strings.Contains(val, ","):
		m[k] = strings.Split(val, ",")
	default:
		if n, err := strconv.Atoi(val); err == nil {
			m[k] = n
		} else {
			m[k] = val
		}
	}
	return nil
}

const usage = `aeth — AETHERION command-line interface

Usage:
  aeth login [--url URL] [--email EMAIL]        sign in (password from prompt or AETH_PASSWORD)
  aeth logout
  aeth context [ORG]                             show or select the active organization
  aeth orgs                                      list organizations
  aeth providers                                 list providers and their declared capabilities
  aeth secrets put NAME                          store a secret (value from stdin); prints its reference
  aeth connections [list]
  aeth connections create --provider P --name N [--config k=v ...] [--secret-ref REF] [--discover]
  aeth discover CONNECTION_ID
  aeth entities [--type T] [--q TEXT] [--limit N]
  aeth entity ID                                 show an entity with its edges
  aeth impact ID [--depth N]                     NEXUS blast radius
  aeth history ID                                entity versions (time machine)
  aeth govern ID [--owner O] [--class C] [--mode M] [--region R] [--residency X] [--desired JSON]
  aeth drift [fix ENTITY_ID [ENV]]               desired vs observed, with remediation
  aeth health                                    graph freshness and governance coverage
  aeth retention [list] | set CLASS DAYS | apply  observation-history retention
  aeth changes [list] [--status S]
  aeth changes create --connection ID --op OPERATION [--param k=v ...] [--env ENV] [--title T] [--wait]
  aeth changes show ID | approve ID [--comment C] | reject ID | cancel ID | wait ID | start-now ID --comment REASON
  aeth windows [list|weekly|once|end]            maintenance windows: when approved changes may start
  aeth updates [list|show|request|backup|approve|start|cancel]  updates of this installation, checked and recorded
  aeth standin [list|add|end]                    who approves in your place while you are away
  aeth emergency [list|take|show|end|approve|deny|review|members|allow|disallow]   emergency access
  aeth policies replay FILE.rego [--days N]      what a draft policy would have done to past changes
  aeth blueprints [list] | validate FILE | push FILE | show ID | publish ID | retire ID | verify ID
  aeth resources [list] | show ID | request RES PROJECT PURPOSE | approve|reject|reclaim ALLOCATION [note] | retire ID
  aeth envs [list] | show ID | teardown ID [--wait] | extend ID HOURS
  aeth envs upgrade ID [--version V] [--input k=v ...] [--bind slot=ID ...] [--plan] [--yes] [--wait]
  aeth envs rollback ID [--plan] [--yes] [--wait] | revisions ID | quotas
  aeth blueprints test ID --bind slot=CONN_ID [--input k=v ...] [--type T] [--wait]
  aeth envs create --name N --type T --blueprint B [--version V] [--input k=v ...] [--bind slot=CONN_ID ...] [--ttl H] [--wait]
  aeth runs                                      workflow runs
  aeth deadletters [replay JOB_ID REASON...]     failed jobs and controlled replay
  aeth ledger [verify]                           hash-chained change ledger
  aeth costs [report --by DIM | import --source S FILE | waste | recs [refresh|accept|dismiss]]
  aeth budgets [create NAME --amount N --currency EUR [--scope project:x] [--parent ID] [--enforce] | archive ID]
  aeth rates [set PROVIDER OPERATION MONTHLY CURRENCY]
  aeth backups [list|show|run|verify|restore|policies|policy|report|coverage]   database backups and restore tests
  aeth migrations [list|modes|create|assess|map|wave|run|status|rejects|redrive|readiness|cutover|decide|rollback|report]   data migrations
  aeth incidents [list|open|show|ack|mitigate|resolve|note|correlate|close|postmortem]   incidents
  aeth alerts [list|send]                                  deduplicated, routed alerts
  aeth oncall                                              who is on call now
  aeth ops [health|services|sla|slos|tasks]                service health, SLOs and SLAs
  aeth audit [export|verify-export|anchor|anchors|streams]   signed exports, anchors, sending entries out
  aeth compliance [posture|assess|frameworks|retention|apply-retention]   controls and frameworks
  aeth dr [plans|create|show|drill|result]                               disaster recovery plans and drills
  aeth artifact [list|register|sbom|vulns|licenses|sign|attest|verify]   software supply chain
  aeth advisories [import|list]                                          OSV vulnerability advisories
  aeth pipelines [list|create|runs|history|report-tests|link-artifact|template]   CI runs and tests
  aeth releases [list|create|approve] · aeth deploy · aeth deployments [advance|rollback] · aeth lineage
  aeth work [list|add|set|block|comment|trace|board|roadmap|gantt|sprints]   work items and planning
  aeth ext [search|install|upgrade|promote|rollback|invoke|publish|keygen]   extensions and marketplace
  aeth ai [chat|endpoints|models|aliases|usage|agents|tool-calls|approve|kill-switch|scan]   AI gateway and agents
  aeth broker [offerings|compare|ask|requests|approve|order|fulfil|cancel]          compare offerings; honest acquisition
  aeth kb [list|show|export]                     knowledge center
  aeth actions · aeth run ACTION k=v... · aeth requests [show|approve|reject]   developer self-service
  aeth data [profiles|schema|health|query|history|approve|export|import|classify|check]   data explorer
  aeth quality [upload|coverage|findings|suppress|suppressions|revoke|gate|check|contract|contracts]   scans, findings, gates, API contracts
  aeth contract [diff|verify]                       local API contract diff and provider verification
  aeth hooks [install|uninstall|status|run]         local Git hooks: secrets, conflict markers, large files, commit rules
  aeth sso [show|set FILE] · aeth scim [list|create|revoke]   single sign-on and provisioning
  aeth remote [targets|request|requests|approve|deny|open|sessions|revoke|ca] · aeth ssh TARGET   remote access
  aeth settings [set --providers a,b --max-token-ttl N --default-env-ttl H --require-project]
  aeth members [role ID ROLE | remove ID | signout ID | offboard ID TO REASON...]
  aeth sa [create NAME [ROLE] | token ID NAME SCOPES [DAYS] | disable ID]   service accounts
  aeth sessions [revoke ID | revoke-others]      your login sessions
  aeth delegate [--ttl S] SCOPES PURPOSE...      short-lived delegated token
  aeth inbox [read]                              your notifications
  aeth reviews [start NAME | show ID | keep|revoke RID ITEM | complete ID]
  aeth diagnostics [-o FILE]                     support bundle (no secrets)
  aeth audit [--limit N] | aeth audit verify
  aeth evidence [list] | evidence download ID [-o FILE] | evidence verify FILE
  aeth offline keygen|build|verify|apply|rollback|status   signed offline update bundles
  aeth license sign|verify|show|install|remove           installation subscription (never switches features off)
  aeth version

Global flags: --json (raw JSON output). Environment: AETH_URL, AETH_TOKEN, AETH_ORG, AETH_CONFIG.
`

func main() {
	args := os.Args[1:]
	var rest []string
	for _, a := range args {
		if a == "--json" {
			jsonOut = true
		} else {
			rest = append(rest, a)
		}
	}
	if len(rest) == 0 || rest[0] == "help" || rest[0] == "-h" || rest[0] == "--help" {
		fmt.Print(usage)
		return
	}
	if rest[0] == "offline" { // air-gapped hosts have no control plane to talk to
		cmdOffline(rest[1:])
		return
	}
	if rest[0] == "license" && len(rest) > 1 && licenseOffline(rest[1:]) {
		return
	}
	cfg = loadConfig()
	cmd, rest := rest[0], rest[1:]
	switch cmd {
	case "version":
		fmt.Println("aeth", version)
		var meta map[string]any
		if call("GET", "/api/v1/meta", nil, &meta) == nil {
			fmt.Printf("server %s (%s) at %s, cell %s, AI enabled: %v\n", s(meta["version"]), s(meta["stage"]), cfg.URL, s(meta["cell_id"]), meta["ai_enabled"])
		}
	case "login":
		cmdLogin(rest)
	case "logout":
		_ = call("POST", "/api/v1/auth/logout", nil, nil)
		cfg.Token = ""
		check(saveConfig(cfg))
		fmt.Println("logged out")
	case "context":
		if len(rest) == 1 {
			cfg.Org = rest[0]
			check(saveConfig(cfg))
		}
		fmt.Printf("url=%s org=%s authenticated=%v\n", cfg.URL, cfg.Org, cfg.Token != "")
	case "orgs":
		var me map[string]any
		check(call("GET", "/api/v1/me", nil, &me))
		if jsonOut {
			printJSON(me["orgs"])
			return
		}
		var rows [][]string
		for _, o := range me["orgs"].([]any) {
			m := o.(map[string]any)
			rows = append(rows, []string{s(m["slug"]), s(m["name"]), s(m["role"]), s(m["cell_id"])})
		}
		table([]string{"SLUG", "NAME", "ROLE", "CELL"}, rows)
	case "providers":
		var r map[string]any
		check(call("GET", "/api/v1/providers", nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		for _, p := range r["items"].([]any) {
			m := p.(map[string]any)
			sim := ""
			if m["simulated"] == true {
				sim = "  [SIMULATED]"
			}
			fmt.Printf("%s — %s v%s%s\n  discover: %s\n", s(m["name"]), s(m["display_name"]), s(m["version"]), sim, s(m["discover"]))
			for _, o := range list(m["operations"]) {
				op := o.(map[string]any)
				fmt.Printf("  op %-28s %-22s risk=%s destructive=%v\n", s(op["name"]), s(op["support"]), s(op["base_risk"]), op["destructive"])
			}
			for _, l := range list(m["limitations"]) {
				fmt.Printf("  limitation: %s\n", s(l))
			}
		}
	case "secrets":
		if len(rest) != 2 || rest[0] != "put" {
			die("usage: aeth secrets put NAME < value")
		}
		val, _ := io.ReadAll(bufio.NewReader(os.Stdin))
		var r map[string]any
		check(call("POST", org()+"/secrets", map[string]any{"name": rest[1], "value": strings.TrimRight(string(val), "\r\n")}, &r))
		fmt.Println(s(r["ref"]))
	case "connections":
		cmdConnections(rest)
	case "discover":
		if len(rest) != 1 {
			die("usage: aeth discover CONNECTION_ID")
		}
		var r map[string]any
		check(call("POST", org()+"/connections/"+rest[0]+"/discover", nil, &r))
		fmt.Println("discovery scheduled, run", s(r["run_id"]))
	case "entities":
		fs := flag.NewFlagSet("entities", flag.ExitOnError)
		typ := fs.String("type", "", "entity type")
		q := fs.String("q", "", "search text")
		limit := fs.Int("limit", 50, "max rows")
		_ = fs.Parse(rest)
		var r map[string]any
		check(call("GET", fmt.Sprintf("%s/entities?type=%s&q=%s&limit=%d", org(), *typ, *q, *limit), nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range r["items"].([]any) {
			m := it.(map[string]any)
			flag := ""
			if m["simulated"] == true {
				flag = "SIMULATED"
			}
			rows = append(rows, []string{s(m["id"]), s(m["type"]), s(m["name"]), s(m["management_mode"]), s(m["lifecycle_state"]), flag})
		}
		table([]string{"ID", "TYPE", "NAME", "MODE", "STATE", ""}, rows)
		fmt.Printf("%v of %v\n", len(rows), r["total"])
	case "entity":
		need(rest, 1, "aeth entity ID")
		var r map[string]any
		check(call("GET", org()+"/entities/"+rest[0], nil, &r))
		printJSON(r)
	case "history":
		need(rest, 1, "aeth history ID")
		var r map[string]any
		check(call("GET", org()+"/entities/"+rest[0]+"/history", nil, &r))
		printJSON(r)
	case "impact":
		need(rest, 1, "aeth impact ID [--depth N]")
		fs := flag.NewFlagSet("impact", flag.ExitOnError)
		depth := fs.Int("depth", 6, "max depth")
		_ = fs.Parse(rest[1:])
		var r map[string]any
		check(call("GET", fmt.Sprintf("%s/entities/%s/impact?depth=%d", org(), rest[0], *depth), nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		t := r["target"].(map[string]any)
		fmt.Printf("Blast radius of %s (%s) — level: %s\n\n", s(t["name"]), s(t["type"]), s(r["level"]))
		var rows [][]string
		for _, it := range r["impacted"].([]any) {
			m := it.(map[string]any)
			conf := m["confidence"].(float64)
			mark := ""
			if conf < 0.6 {
				mark = "low confidence"
			}
			rows = append(rows, []string{strconv.Itoa(int(m["depth"].(float64))), s(m["type"]), s(m["name"]), fmt.Sprintf("%.2f", conf), s(m["via"]), mark})
		}
		table([]string{"DEPTH", "TYPE", "NAME", "CONFIDENCE", "VIA", ""}, rows)
		fmt.Println("\nAssumptions:")
		for _, a := range r["assumptions"].([]any) {
			fmt.Println("  -", s(a))
		}
		if u, ok := r["unknowns"].([]any); ok && len(u) > 0 {
			fmt.Println("Unknowns:")
			for _, x := range u {
				m := x.(map[string]any)
				fmt.Printf("  - %s\n    resolve by: %s\n", s(m["question"]), s(m["resolved_by"]))
			}
		}
	case "changes":
		cmdChanges(rest)
	case "blueprints":
		cmdBlueprints(rest)
	case "resources":
		cmdResources(rest)
	case "govern":
		cmdGovern(rest)
	case "costs":
		cmdCosts(rest)
	case "budgets":
		cmdBudgets(rest)
	case "rates":
		cmdRates(rest)
	case "backups":
		cmdBackups(rest)
	case "migrations", "migrate":
		cmdMigrations(rest)
	case "incidents", "incident":
		cmdIncidents(rest)
	case "alerts":
		cmdAlerts(rest)
	case "oncall":
		cmdOnCall(rest)
	case "ops":
		cmdOps(rest)
	case "settings":
		cmdSettings(rest)
	case "members":
		cmdMembers(rest)
	case "sa", "service-accounts":
		cmdServiceAccounts(rest)
	case "sessions":
		cmdSessions(rest)
	case "delegate":
		cmdDelegate(rest)
	case "inbox":
		cmdInbox(rest)
	case "reviews":
		cmdReviews(rest)
	case "deadletters":
		cmdDeadLetters(rest)
	case "ledger":
		cmdLedger(rest)
	case "license":
		cmdLicense(rest)
	case "diagnostics":
		cmdDiagnostics(rest)
	case "drift":
		cmdDrift(rest)
	case "health":
		cmdHealth()
	case "retention":
		cmdRetention(rest)
	case "envs", "environments":
		cmdEnvs(rest)
	case "runs":
		var r map[string]any
		check(call("GET", org()+"/workflows", nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range r["items"].([]any) {
			m := it.(map[string]any)
			rows = append(rows, []string{s(m["id"]), s(m["kind"]), s(m["subject"]), s(m["status"]), s(m["created_at"])})
		}
		table([]string{"ID", "KIND", "SUBJECT", "STATUS", "CREATED"}, rows)
	case "compliance":
		cmdCompliance(rest)
	case "dr":
		cmdDR(rest)
	case "artifact", "artifacts":
		cmdArtifact(rest)
	case "advisories":
		cmdAdvisories(rest)
	case "pipelines":
		cmdPipelines(rest)
	case "releases":
		cmdReleases(rest)
	case "deploy":
		cmdDeploy(rest)
	case "deployments":
		cmdDeployments(rest)
	case "lineage":
		cmdLineage(rest)
	case "api":
		cmdAPI(rest)
	case "actions":
		cmdActions(rest)
	case "run":
		cmdRun(rest)
	case "requests":
		cmdRuns(rest)
	case "data":
		cmdData(rest)
	case "work":
		cmdWork(rest)
	case "ext":
		cmdExt(rest)
	case "ai":
		cmdAI(rest)
	case "broker":
		cmdBroker(rest)
	case "kb":
		cmdKB(rest)
	case "commits":
		cmdCommits(rest)
	case "trace":
		cmdTrace(rest)
	case "repos":
		cmdRepos(rest)
	case "deps":
		cmdDeps(rest)
	case "me":
		cmdMe(rest)
	case "arch":
		cmdArch(rest)
	case "export":
		cmdExport(rest)
	case "maturity":
		cmdMaturity(rest)
	case "scorecards":
		cmdScorecards(rest)
	case "search":
		cmdSearch(rest)
	case "decisions":
		cmdDecisions(rest)
	case "decision":
		cmdDecision(rest)
	case "lessons":
		cmdLessons(rest)
	case "lesson":
		cmdLesson(rest)
	case "link":
		cmdLink(rest)
	case "graph":
		cmdGraph(rest)
	case "timeline":
		cmdTimeline(rest)
	case "compare":
		cmdCompare(rest)
	case "reconstruct":
		cmdReconstruct(rest)
	case "evolution":
		cmdEvolution(rest)
	case "spof":
		cmdSpof(rest)
	case "unknowns":
		cmdUnknowns(rest)
	case "unknown":
		cmdUnknown(rest)
	case "integrations":
		cmdIntegrations(rest)
	case "metrics":
		cmdMetrics(rest)
	case "capacity":
		cmdCapacity(rest)
	case "forecast":
		cmdForecast(rest)
	case "quality":
		cmdQuality(rest)
	case "contract":
		cmdContract(rest)
	case "hooks":
		cmdHooks(rest)
	case "remote":
		cmdRemote(rest)
	case "ssh":
		cmdSSH(rest)
	case "updates":
		cmdUpdates(rest)
	case "standin", "stand-in":
		cmdStandIn(rest)
	case "emergency":
		cmdEmergency(rest)
	case "windows":
		cmdWindows(rest)
	case "policies":
		cmdPolicies(rest)
	case "sso":
		cmdSSO(rest)
	case "scim":
		cmdScim(rest)
	case "audit":
		if cmdAuditExtra(rest) {
			return
		}
		if len(rest) > 0 && rest[0] == "verify" {
			var r map[string]any
			check(call("GET", org()+"/audit/verify", nil, &r))
			printJSON(r)
			if r["valid"] != true {
				os.Exit(3)
			}
			return
		}
		var r map[string]any
		check(call("GET", org()+"/audit?limit=50", nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range r["items"].([]any) {
			m := it.(map[string]any)
			rows = append(rows, []string{s(m["seq"]), s(m["ts"]), s(m["actor"]), s(m["action"]), s(m["target"]), s(m["outcome"]), s(m["entry_hash"])[:12]})
		}
		table([]string{"SEQ", "TIME", "ACTOR", "ACTION", "TARGET", "OUTCOME", "HASH"}, rows)
	case "evidence":
		cmdEvidence(rest)
	default:
		fmt.Print(usage)
		os.Exit(2)
	}
}

func need(args []string, n int, u string) {
	if len(args) < n {
		die("usage: %s", u)
	}
}

func cmdLogin(args []string) {
	fs := flag.NewFlagSet("login", flag.ExitOnError)
	url := fs.String("url", cfg.URL, "control plane URL")
	email := fs.String("email", "", "email")
	_ = fs.Parse(args)
	cfg.URL = *url
	if *email == "" {
		fmt.Print("Email: ")
		r := bufio.NewReader(os.Stdin)
		line, _ := r.ReadString('\n')
		*email = strings.TrimSpace(line)
	}
	pw := os.Getenv("AETH_PASSWORD")
	if pw == "" {
		fmt.Print("Password: ")
		b, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Println()
		check(err)
		pw = string(b)
	}
	var r map[string]any
	cfg.Token = ""
	body := map[string]any{"email": *email, "password": pw, "code": os.Getenv("AETH_CODE")}
	err := call("POST", "/api/v1/auth/login", body, &r)
	var ae *apiErr
	if errors.As(err, &ae) && ae.Code == "second_factor_needed" {
		fmt.Print("Code from your authenticator app, or a recovery code: ")
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		body["code"] = strings.TrimSpace(line)
		err = call("POST", "/api/v1/auth/login", body, &r)
	}
	check(err)
	cfg.Token = r["token"].(string)
	if orgs, ok := r["orgs"].([]any); ok && len(orgs) > 0 && cfg.Org == "" {
		cfg.Org = orgs[0].(map[string]any)["slug"].(string)
	}
	check(saveConfig(cfg))
	fmt.Printf("logged in as %s; organization: %s\n", *email, cfg.Org)
}

func cmdConnections(args []string) {
	if len(args) == 0 || args[0] == "list" {
		var r map[string]any
		check(call("GET", org()+"/connections", nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range r["items"].([]any) {
			m := it.(map[string]any)
			sim := ""
			if m["simulated"] == true {
				sim = "SIMULATED"
			}
			rows = append(rows, []string{s(m["id"]), s(m["name"]), s(m["provider"]), s(m["status"]), s(m["entity_count"]), s(m["last_discovery_at"]), sim})
		}
		table([]string{"ID", "NAME", "PROVIDER", "STATUS", "ENTITIES", "LAST DISCOVERY", ""}, rows)
		return
	}
	if args[0] == "retire" {
		need(args, 3, "aeth connections retire ID REASON...")
		check(call("POST", org()+"/connections/"+args[1]+"/retire", map[string]any{"reason": strings.Join(args[2:], " ")}, nil))
		fmt.Println("connection retired; history and evidence are kept")
		return
	}
	if args[0] == "rename" {
		need(args, 3, "aeth connections rename ID NEW_NAME")
		check(call("PATCH", org()+"/connections/"+args[1], map[string]any{"name": args[2]}, nil))
		fmt.Println("connection renamed")
		return
	}
	if args[0] != "create" {
		die("usage: aeth connections [list|create|rename|retire]")
	}
	fs := flag.NewFlagSet("create", flag.ExitOnError)
	prov := fs.String("provider", "", "provider name")
	name := fs.String("name", "", "connection name")
	ref := fs.String("secret-ref", "", "secret reference (local:NAME or env:AETHER_SECRET_X)")
	mode := fs.String("mode", "observed", "management mode")
	disc := fs.Bool("discover", false, "start discovery immediately")
	conf := kv{}
	fs.Var(conf, "config", "config key=value (repeatable)")
	_ = fs.Parse(args[1:])
	var r map[string]any
	check(call("POST", org()+"/connections", map[string]any{"provider": *prov, "name": *name, "config": map[string]any(conf), "secret_ref": *ref,
		"management_mode": *mode, "discover": *disc}, &r))
	c := r["connection"].(map[string]any)
	fmt.Printf("connection %s created", s(c["id"]))
	if r["discovery_run_id"] != "" {
		fmt.Printf("; discovery run %s", s(r["discovery_run_id"]))
	}
	fmt.Println()
}

func cmdChanges(args []string) {
	if len(args) == 0 || args[0] == "list" {
		fs := flag.NewFlagSet("list", flag.ExitOnError)
		st := fs.String("status", "", "filter by status")
		if len(args) > 0 {
			_ = fs.Parse(args[1:])
		}
		var r map[string]any
		check(call("GET", org()+"/changes?status="+*st, nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range r["items"].([]any) {
			m := it.(map[string]any)
			rows = append(rows, []string{s(m["id"]), s(m["operation"]), s(m["environment"]), s(m["risk_level"]), s(m["status"]), s(m["requester_email"])})
		}
		table([]string{"ID", "OPERATION", "ENV", "RISK", "STATUS", "REQUESTED BY"}, rows)
		return
	}
	switch args[0] {
	case "create":
		fs := flag.NewFlagSet("create", flag.ExitOnError)
		conn := fs.String("connection", "", "connection id")
		op := fs.String("op", "", "operation")
		env := fs.String("env", "development", "environment")
		title := fs.String("title", "", "title")
		wait := fs.Bool("wait", false, "wait for a terminal or approval state")
		params := kv{}
		fs.Var(params, "param", "operation parameter key=value (repeatable)")
		_ = fs.Parse(args[1:])
		var r map[string]any
		check(call("POST", org()+"/changes", map[string]any{"connection_id": *conn, "operation": *op, "params": map[string]any(params), "environment": *env, "title": *title}, &r))
		fmt.Println("change", s(r["id"]), "status", s(r["status"]))
		if *wait {
			waitChange(s(r["id"]))
		}
	case "show":
		need(args, 2, "aeth changes show ID")
		var r map[string]any
		check(call("GET", org()+"/changes/"+args[1], nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		showChange(r)
	case "approve", "reject", "cancel", "start-now":
		need(args, 2, "aeth changes "+args[0]+" ID")
		fs := flag.NewFlagSet(args[0], flag.ExitOnError)
		comment := fs.String("comment", "", "comment or reason")
		_ = fs.Parse(args[2:])
		body := map[string]any{"comment": *comment}
		if args[0] == "cancel" || args[0] == "start-now" {
			body = map[string]any{"reason": *comment}
		}
		var r map[string]any
		check(call("POST", org()+"/changes/"+args[1]+"/"+args[0], body, &r))
		fmt.Println("change", s(r["id"]), "status", s(r["status"]))
	case "wait":
		need(args, 2, "aeth changes wait ID")
		waitChange(args[1])
	default:
		die("unknown changes subcommand %q", args[0])
	}
}

func waitChange(id string) {
	stop := map[string]bool{"succeeded": true, "verification_failed": true, "inconclusive": true, "failed": true, "policy_denied": true, "rejected": true, "cancelled": true, "awaiting_approval": true}
	last := ""
	for i := 0; i < 600; i++ {
		var r map[string]any
		check(call("GET", org()+"/changes/"+id, nil, &r))
		st := s(r["status"])
		if st != last {
			fmt.Printf("%s  %s\n", time.Now().Format("15:04:05"), st)
			last = st
		}
		if st == "approved" && r["scheduled_for"] != nil {
			fmt.Println("waits for a maintenance window that opens", s(r["scheduled_for"]))
			return
		}
		if stop[st] {
			showChange(r)
			if st != "succeeded" && st != "awaiting_approval" {
				os.Exit(4)
			}
			return
		}
		time.Sleep(time.Second)
	}
	die("timed out waiting for change %s", id)
}

func showChange(r map[string]any) {
	sim := ""
	if r["simulated"] == true {
		sim = " [SIMULATED]"
	}
	fmt.Printf("\n%s%s\n  operation: %s  environment: %s  risk: %s  status: %s\n", s(r["title"]), sim, s(r["operation"]), s(r["environment"]), s(r["risk_level"]), s(r["status"]))
	if r["scheduled_for"] != nil {
		fmt.Println("  waits for a maintenance window that opens", s(r["scheduled_for"]))
	}
	if p, ok := r["plan"].(map[string]any); ok {
		fmt.Println("  plan (exact:", s(p["exact"])+"):")
		if st, ok := p["statements"].([]any); ok {
			for _, x := range st {
				fmt.Println("    ", s(x))
			}
		}
	}
	if p, ok := r["policy"].(map[string]any); ok {
		fmt.Printf("  policy: %s (%s)\n", s(p["effect"]), s(p["policy_version"]))
		for _, x := range p["reasons"].([]any) {
			m := x.(map[string]any)
			fmt.Printf("    - [%s] %s\n", s(m["rule"]), s(m["message"]))
		}
	}
	if v, ok := r["verification"].(map[string]any); ok {
		if checks, ok := v["checks"].([]any); ok {
			fmt.Println("  verification:", s(v["outcome"]))
			for _, x := range checks {
				m := x.(map[string]any)
				mark := "✗"
				if m["passed"] == true {
					mark = "✓"
				}
				fmt.Printf("    %s %s %s\n", mark, s(m["name"]), s(m["detail"]))
			}
		}
	}
	if r["evidence_id"] != nil {
		fmt.Println("  evidence:", s(r["evidence_id"]))
	}
}

func cmdEvidence(args []string) {
	if len(args) == 0 || args[0] == "list" {
		var r map[string]any
		check(call("GET", org()+"/evidence", nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range r["items"].([]any) {
			m := it.(map[string]any)
			rows = append(rows, []string{s(m["id"]), s(m["kind"]), s(m["subject"]), s(m["blob_sha256"])[:16], s(m["created_at"])})
		}
		table([]string{"ID", "KIND", "SUBJECT", "SHA256", "CREATED"}, rows)
		return
	}
	switch args[0] {
	case "download":
		need(args, 2, "aeth evidence download ID [-o FILE]")
		fs := flag.NewFlagSet("download", flag.ExitOnError)
		outFile := fs.String("o", "", "output file")
		_ = fs.Parse(args[2:])
		var raw []byte
		check(call("GET", org()+"/evidence/"+args[1]+"/download", nil, &raw))
		if *outFile == "" {
			*outFile = "evidence-" + args[1] + ".json"
		}
		check(os.WriteFile(*outFile, raw, 0o644))
		h := sha256.Sum256(raw)
		fmt.Printf("wrote %s (sha256 %s)\n", *outFile, hex.EncodeToString(h[:]))
	case "verify":
		need(args, 2, "aeth evidence verify FILE")
		verifyFile(args[1])
	default:
		die("unknown evidence subcommand")
	}
}

// verifyFile checks an evidence bundle offline, without trusting the server.
func verifyFile(path string) {
	raw, err := os.ReadFile(path)
	check(err)
	var b struct {
		Format  string `json:"format"`
		Subject string `json:"subject"`
		Items   []struct {
			Name   string          `json:"name"`
			SHA256 string          `json:"sha256"`
			Body   json.RawMessage `json:"body"`
		} `json:"items"`
	}
	check(json.Unmarshal(raw, &b))
	h := sha256.Sum256(raw)
	fmt.Printf("bundle %s (%s)\nfile sha256 %s\n", b.Subject, b.Format, hex.EncodeToString(h[:]))
	failed := 0
	names := []string{}
	for _, it := range b.Items {
		var buf bytes.Buffer
		ok := json.Compact(&buf, it.Body) == nil
		sum := sha256.Sum256(buf.Bytes())
		ok = ok && hex.EncodeToString(sum[:]) == it.SHA256
		mark := "✓"
		if !ok {
			mark = "✗"
			failed++
		}
		names = append(names, fmt.Sprintf("  %s %s", mark, it.Name))
	}
	sort.Strings(names)
	fmt.Println(strings.Join(names, "\n"))
	if failed > 0 {
		fmt.Printf("%d item(s) failed verification\n", failed)
		os.Exit(3)
	}
	fmt.Println("all items verified")
}

// list reads a JSON array that may be absent.
func list(v any) []any {
	l, _ := v.([]any)
	return l
}
