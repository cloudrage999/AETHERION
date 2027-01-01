package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net/url"
	"os"
	"strings"
)

func usageMigrations() {
	fmt.Fprintln(os.Stderr, `usage:
  aeth migrations [list]                                   migrations
  aeth migrations modes                                    consistency modes and what they guarantee
  aeth migrations create NAME --from CONN:SCHEMA --to CONN:SCHEMA [--chunk N] [--parallel N] [--rps N]
  aeth migrations show ID                                  assessment, mapping, waves and runs
  aeth migrations assess ID
  aeth migrations map ID FILE.json                         save a new mapping version
  aeth migrations approve-mapping ID VERSION
  aeth migrations wave ID NAME --tables a,b [--max-rejected N] [--owner USER_ID]
  aeth migrations run ID WAVE_ID [--dry-run [--sample N]] [--confirm-quiesced]
  aeth migrations status ID RUN_ID | pause ID RUN_ID | resume ID RUN_ID
  aeth migrations rejects ID | redrive ID WAVE_ID
  aeth migrations readiness ID [--env ENV]                 what to know before a cutover
  aeth migrations cutover ID [--env ENV] [--no-backup REASON] REASON...
  aeth migrations decommission ID REASON...
  aeth migrations decide ID APPROVAL_ID approve|reject [NOTE...]
  aeth migrations rollback-plan ID | rollback ID [--ack] REASON...
  aeth migrations report ID`)
	os.Exit(2)
}

func splitRef(v string) (string, string) {
	c, s, ok := strings.Cut(v, ":")
	if !ok {
		usageMigrations()
	}
	return c, s
}

// cmdMigrations covers table-data migrations.
func cmdMigrations(args []string) {
	sub := "list"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub, args = args[0], args[1:]
	}
	need := func(n int) {
		if len(args) < n {
			usageMigrations()
		}
	}
	base := func(id string) string { return org() + "/migrations/" + id }
	show := func(r map[string]any) {
		if jsonOut {
			printJSON(r)
			return
		}
		b, _ := json.MarshalIndent(r, "", "  ")
		fmt.Println(string(b))
	}
	switch sub {
	case "list":
		var r map[string]any
		check(call("GET", org()+"/migrations", nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range anyList(r["items"]) {
			m := it.(map[string]any)
			rows = append(rows, []string{s(m["id"]), s(m["name"]), s(m["status"]), s(m["source_connection"]) + ":" + s(m["source_schema"]),
				s(m["target_connection"]) + ":" + s(m["target_schema"]), s(m["mode"])})
		}
		table([]string{"ID", "NAME", "STATUS", "SOURCE", "TARGET", "MODE"}, rows)
	case "modes":
		var r map[string]any
		check(call("GET", org()+"/migration-modes", nil, &r))
		var rows [][]string
		for _, it := range anyList(r["items"]) {
			m := it.(map[string]any)
			rows = append(rows, []string{s(m["mode"]), s(m["support"]), s(m["guarantee"])})
		}
		table([]string{"MODE", "SUPPORT", "GUARANTEE"}, rows)
	case "create":
		fs := flag.NewFlagSet("migrations create", flag.ExitOnError)
		from := fs.String("from", "", "source CONNECTION_ID:SCHEMA")
		to := fs.String("to", "", "target CONNECTION_ID:SCHEMA")
		chunk := fs.Int("chunk", 0, "rows per chunk")
		par := fs.Int("parallel", 0, "maximum parallel chunks")
		rps := fs.Int("rps", 0, "rows per second across all chunks (0 = unlimited)")
		pos := parseInterspersed(fs, args)
		if len(pos) != 1 || *from == "" || *to == "" {
			usageMigrations()
		}
		sc, ss := splitRef(*from)
		tc, ts := splitRef(*to)
		var r map[string]any
		check(call("POST", org()+"/migrations", map[string]any{"name": pos[0], "source_connection_id": sc, "source_schema": ss, "target_connection_id": tc,
			"target_schema": ts, "chunk_rows": *chunk, "max_parallel": *par, "rows_per_second": *rps}, &r))
		fmt.Printf("migration %s created\n", s(r["migration"].(map[string]any)["id"]))
	case "show", "report", "rollback-plan", "rejects":
		need(1)
		path := map[string]string{"show": "", "report": "/report", "rollback-plan": "/rollback-plan", "rejects": "/rejects"}[sub]
		var r map[string]any
		check(call("GET", base(args[0])+path, nil, &r))
		if sub == "rejects" && !jsonOut {
			var rows [][]string
			for _, it := range anyList(r["items"]) {
				m := it.(map[string]any)
				rows = append(rows, []string{s(m["table"]), s(m["key"]), s(m["status"]), s(m["reason"])})
			}
			table([]string{"TABLE", "KEY", "STATUS", "REASON"}, rows)
			return
		}
		show(r)
	case "assess":
		need(1)
		check(call("POST", base(args[0])+"/assess", nil, nil))
		fmt.Println("assessment started")
	case "map":
		need(2)
		data, err := os.ReadFile(args[1])
		check(err)
		var spec any
		check(json.Unmarshal(data, &spec))
		var r map[string]any
		check(call("PUT", base(args[0])+"/mapping", spec, &r))
		mp := r["mapping"].(map[string]any)
		fmt.Printf("mapping version %s saved (digest %s)\n", s(mp["version"]), short(mp["digest"]))
		for _, w := range anyList(mp["warnings"]) {
			fmt.Println("  warning:", s(w))
		}
	case "approve-mapping":
		need(2)
		check(call("POST", base(args[0])+"/mappings/"+args[1]+"/approve", nil, nil))
		fmt.Println("mapping approved")
	case "wave":
		fs := flag.NewFlagSet("migrations wave", flag.ExitOnError)
		tables := fs.String("tables", "", "comma-separated source tables")
		maxRej := fs.Int("max-rejected", 0, "accept the wave with at most N open rejected records")
		owner := fs.String("owner", "", "owner user id")
		pos := parseInterspersed(fs, args)
		if len(pos) != 2 || *tables == "" {
			usageMigrations()
		}
		var r map[string]any
		check(call("POST", base(pos[0])+"/waves", map[string]any{"name": pos[1], "tables": strings.Split(*tables, ","), "owner_id": *owner,
			"acceptance": map[string]any{"max_rejected": *maxRej}}, &r))
		w := r["wave"].(map[string]any)
		fmt.Printf("wave %s planned\n", s(w["id"]))
		for _, x := range anyList(w["warnings"]) {
			fmt.Println("  warning:", s(x))
		}
	case "run":
		fs := flag.NewFlagSet("migrations run", flag.ExitOnError)
		dry := fs.Bool("dry-run", false, "copy a sample inside a transaction that is rolled back")
		sample := fs.Int("sample", 100, "rows per table for a dry run")
		quiesced := fs.Bool("confirm-quiesced", false, "confirm writes to the source tables are stopped (offline mode)")
		pos := parseInterspersed(fs, args)
		if len(pos) != 2 {
			usageMigrations()
		}
		body := map[string]any{"kind": "copy", "confirm_source_quiesced": *quiesced}
		if *dry {
			body = map[string]any{"kind": "dry_run", "sample": *sample}
		}
		var r map[string]any
		check(call("POST", base(pos[0])+"/waves/"+pos[1]+"/runs", body, &r))
		fmt.Printf("run %s started\n", s(r["run"].(map[string]any)["id"]))
	case "status":
		need(2)
		var r map[string]any
		check(call("GET", base(args[0])+"/runs/"+args[1], nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		run := r["run"].(map[string]any)
		fmt.Printf("run %s (%s): %s, parallel %s, accepted %s\n", s(run["id"]), s(run["kind"]), s(run["status"]), s(run["parallel"]), s(run["accepted"]))
		var rows [][]string
		for _, it := range anyList(run["chunks"]) {
			c := it.(map[string]any)
			rows = append(rows, []string{s(c["table"]), s(c["seq"]), s(c["lo"]) + ".." + s(c["hi"]), s(c["status"]), s(c["rows"]), s(c["rejected"]), s(c["attempts"]), short(c["target_sha256"])})
		}
		table([]string{"TABLE", "SEQ", "RANGE", "STATUS", "ROWS", "REJECTED", "ATTEMPTS", "TARGET SHA"}, rows)
	case "pause", "resume":
		need(2)
		check(call("POST", base(args[0])+"/runs/"+args[1]+"/"+sub, nil, nil))
		fmt.Printf("run %sd\n", strings.TrimSuffix(sub, "e"))
	case "redrive":
		need(2)
		var r map[string]any
		check(call("POST", base(args[0])+"/waves/"+args[1]+"/redrive", nil, &r))
		fmt.Printf("re-drive run %s started\n", s(r["run"].(map[string]any)["id"]))
	case "readiness":
		need(1)
		f, pos := flagMap(args)
		if len(pos) != 1 {
			usageMigrations()
		}
		var r map[string]any
		check(call("GET", base(pos[0])+"/readiness?environment="+url.QueryEscape(f["env"]), nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, x := range anyList(r["checks"]) {
			m := x.(map[string]any)
			rows = append(rows, []string{s(m["state"]), s(m["id"]), s(m["detail"])})
		}
		table([]string{"STATE", "CHECK", "DETAIL"}, rows)
		if r["ready"] != true {
			os.Exit(3)
		}
	case "cutover", "decommission":
		f, pos := flagMap(args)
		if len(pos) < 2 {
			usageMigrations()
		}
		body := map[string]any{"reason": strings.Join(pos[1:], " ")}
		if sub == "cutover" {
			body["environment"], body["no_backup_reason"] = f["env"], f["no-backup"]
		}
		var r map[string]any
		check(call("POST", base(pos[0])+"/"+sub, body, &r))
		fmt.Printf("%s approval %s requested\n", sub, s(r["approval"].(map[string]any)["id"]))
	case "decide":
		need(3)
		check(call("POST", base(args[0])+"/approvals/"+args[1]+"/decide", map[string]any{"decision": args[2], "note": strings.Join(args[3:], " ")}, nil))
		fmt.Println("decision recorded")
	case "rollback":
		fs := flag.NewFlagSet("migrations rollback", flag.ExitOnError)
		ack := fs.Bool("ack", false, "acknowledge a partial rollback's caveats")
		pos := parseInterspersed(fs, args)
		if len(pos) < 2 {
			usageMigrations()
		}
		var r map[string]any
		check(call("POST", base(pos[0])+"/rollback", map[string]any{"reason": strings.Join(pos[1:], " "), "acknowledge_partial": *ack}, &r))
		fmt.Printf("rollback run %s started\n", s(r["run"].(map[string]any)["id"]))
	default:
		usageMigrations()
	}
}
