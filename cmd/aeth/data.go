package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

func usageData() {
	fmt.Fprintln(os.Stderr, `usage:
  aeth data profiles · aeth data profile add NAME CONNECTION_ID [--database D] [--max-rows N] [--timeout S] [--allow-write]
  aeth data schema PROFILE [--refresh]          tables, columns, keys, indexes and classified columns
  aeth data health PROFILE [--refresh]          replication, slots, connections, sizes, long-running sessions
  aeth data query PROFILE "SQL" [--explain] [--analyze] [--reason R] [--confirm-destructive] [--max-rows N]
  aeth data history [--profile ID] [--status S] [--q TEXT] [--mine] · aeth data show QUERY_ID
  aeth data approve|reject|cancel QUERY_ID [--note N]
  aeth data export QUERY_ID [-o FILE]           CSV (masked columns stay masked)
  aeth data import PROFILE SCHEMA.TABLE FILE.csv [--reason R] [--null-empty]   held for approval
  aeth data classify PROFILE SCHEMA.TABLE.COLUMN CLASS · aeth data check "SQL"
PROFILE is a profile name or id. Writes need allow_write on the profile and a second person's approval.`)
	os.Exit(2)
}

// boolFlags pulls --name switches out of args.
func boolFlags(args []string, names ...string) (map[string]bool, []string) {
	on, rest := map[string]bool{}, []string{}
	for _, a := range args {
		hit := false
		for _, n := range names {
			if a == "--"+n {
				on[n], hit = true, true
			}
		}
		if !hit {
			rest = append(rest, a)
		}
	}
	return on, rest
}

func dataProfileID(ref string) string {
	var r map[string]any
	check(call("GET", org()+"/data/profiles", nil, &r))
	for _, it := range anyList(r["items"]) {
		m := it.(map[string]any)
		if m["id"] == ref || m["name"] == ref {
			return s(m["id"])
		}
	}
	die("no data profile %q", ref)
	return ""
}

func waitDataQuery(id string) map[string]any {
	var r map[string]any
	for i := 0; i < 600; i++ {
		check(call("GET", org()+"/data/queries/"+id, nil, &r))
		q := r["query"].(map[string]any)
		if q["status"] != "queued" {
			return q
		}
		time.Sleep(500 * time.Millisecond)
	}
	die("query %s still queued", id)
	return nil
}

func waitSnapshot(id string) {
	var r map[string]any
	for i := 0; i < 600; i++ {
		check(call("GET", org()+"/data/snapshots/"+id, nil, &r))
		if r["snapshot"].(map[string]any)["status"] != "queued" {
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func printDataResult(q map[string]any) {
	if jsonOut {
		printJSON(q)
		return
	}
	switch q["status"] {
	case "pending_approval":
		fmt.Printf("query %s is waiting for approval (%s%s)\n", s(q["id"]), s(q["statement"]), map[bool]string{true: ", destructive", false: ""}[q["destructive"] == true])
		return
	case "failed":
		fmt.Fprintln(os.Stderr, "query failed:", s(q["error"]))
		os.Exit(1)
	}
	if q["result_withheld"] == true {
		fmt.Println("result withheld: it was produced unmasked and you lack data:unmask")
		return
	}
	res, _ := q["result"].(map[string]any)
	if res == nil {
		fmt.Println(s(q["status"]))
		return
	}
	if res["plan"] != nil {
		printJSON(res["plan"])
		return
	}
	var heads []string
	for _, c := range anyList(res["columns"]) {
		m := c.(map[string]any)
		h := s(m["name"])
		if m["masked"] == true {
			h += "*"
		}
		heads = append(heads, h)
	}
	var rows [][]string
	for _, r := range anyList(res["rows"]) {
		var row []string
		for _, v := range r.([]any) {
			if v == nil {
				row = append(row, "NULL")
			} else {
				row = append(row, s(v))
			}
		}
		rows = append(rows, row)
	}
	if len(heads) > 0 {
		table(heads, rows)
	}
	more := ""
	if res["truncated"] == true {
		more = " (truncated)"
	}
	fmt.Printf("%s · %v rows%s · %v ms\n", s(res["command_tag"]), res["row_count"], more, res["duration_ms"])
	if len(anyList(q["masked_columns"])) > 0 {
		fmt.Println("* masked by data classification")
	}
}

func cmdData(args []string) {
	if len(args) == 0 {
		usageData()
	}
	on, args := boolFlags(args, "explain", "analyze", "confirm-destructive", "mine", "refresh", "allow-write", "null-empty")
	f, pos := ffFlags(args[1:])
	var r map[string]any
	switch args[0] {
	case "profiles":
		check(call("GET", org()+"/data/profiles", nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range anyList(r["items"]) {
			m := it.(map[string]any)
			rows = append(rows, []string{s(m["name"]), s(m["connection"]), s(m["provider"]), s(m["tier"]), fmt.Sprint(m["allow_write"]), s(m["max_rows"]), s(m["id"])})
		}
		table([]string{"PROFILE", "CONNECTION", "PROVIDER", "TIER", "WRITES", "MAX ROWS", "ID"}, rows)
	case "profile":
		if len(pos) != 3 || pos[0] != "add" {
			usageData()
		}
		b := map[string]any{"name": pos[1], "connection_id": pos[2], "allow_write": on["allow-write"]}
		if f["database"] != "" {
			b["database"] = f["database"]
		}
		if f["max-rows"] != "" {
			b["max_rows"] = int(numArg(f["max-rows"]))
		}
		if f["timeout"] != "" {
			b["timeout_seconds"] = int(numArg(f["timeout"]))
		}
		check(call("POST", org()+"/data/profiles", b, &r))
		fmt.Println("created profile", pos[1], s(r["profile"].(map[string]any)["id"]))
	case "schema", "health":
		if len(pos) != 1 {
			usageData()
		}
		pid := dataProfileID(pos[0])
		if on["refresh"] {
			check(call("POST", org()+"/data/profiles/"+pid+"/"+args[0], nil, &r))
			waitSnapshot(s(r["snapshot"].(map[string]any)["id"]))
		}
		check(call("GET", org()+"/data/profiles/"+pid+"/"+args[0], nil, &r))
		snap := r["snapshot"].(map[string]any)
		if jsonOut {
			printJSON(snap)
			return
		}
		if snap["status"] != "succeeded" {
			die("%s snapshot %s: %s", args[0], s(snap["status"]), s(snap["error"]))
		}
		rep := snap["report"].(map[string]any)
		if args[0] == "health" {
			fmt.Printf("server %s · in recovery %v · connections %v/%v · receiver lag %vs\n", s(rep["server_version"]), rep["in_recovery"], rep["connections"], rep["max_connections"], rep["receiver_lag_seconds"])
			var rows [][]string
			for _, x := range anyList(rep["replicas"]) {
				m := x.(map[string]any)
				rows = append(rows, []string{"replica", s(m["application"]), s(m["state"]) + " " + s(m["sync_state"]), s(m["lag_bytes"])})
			}
			for _, x := range anyList(rep["slots"]) {
				m := x.(map[string]any)
				rows = append(rows, []string{"slot", s(m["name"]), fmt.Sprint(m["active"]), s(m["retained_bytes"])})
			}
			if len(rows) > 0 {
				table([]string{"KIND", "NAME", "STATE", "LAG/BYTES"}, rows)
			}
			for _, x := range anyList(rep["findings"]) {
				fmt.Println("!", s(x))
			}
			return
		}
		classified := map[string]string{}
		for _, c := range anyList(snap["classifications"]) {
			m := c.(map[string]any)
			if m["class"] != "none" {
				classified[s(m["schema"])+"."+s(m["table"])+"."+s(m["column"])] = s(m["class"])
			}
		}
		var rows [][]string
		for _, sc := range anyList(rep["schemas"]) {
			sm := sc.(map[string]any)
			for _, tb := range anyList(sm["tables"]) {
				tm := tb.(map[string]any)
				var cols []string
				for _, c := range anyList(tm["columns"]) {
					cm := c.(map[string]any)
					col := s(cm["name"])
					if cl := classified[s(sm["name"])+"."+s(tm["name"])+"."+col]; cl != "" {
						col += "[" + cl + "]"
					}
					cols = append(cols, col)
				}
				rows = append(rows, []string{s(sm["name"]) + "." + s(tm["name"]), s(tm["kind"]), s(tm["row_estimate"]), strings.Join(cols, ", ")})
			}
		}
		table([]string{"TABLE", "KIND", "ROWS~", "COLUMNS"}, rows)
	case "query":
		if len(pos) != 2 {
			usageData()
		}
		b := map[string]any{"sql": pos[1], "explain": on["explain"], "analyze": on["analyze"], "reason": f["reason"], "confirm_destructive": on["confirm-destructive"]}
		if f["max-rows"] != "" {
			b["max_rows"] = int(numArg(f["max-rows"]))
		}
		check(call("POST", org()+"/data/profiles/"+dataProfileID(pos[0])+"/queries", b, &r))
		q := r["query"].(map[string]any)
		if q["status"] == "queued" {
			q = waitDataQuery(s(q["id"]))
		}
		printDataResult(q)
	case "show":
		if len(pos) != 1 {
			usageData()
		}
		check(call("GET", org()+"/data/queries/"+pos[0], nil, &r))
		printDataResult(r["query"].(map[string]any))
	case "history":
		path := org() + "/data/queries?status=" + f["status"] + "&q=" + urlq(f["q"])
		if f["profile"] != "" {
			path += "&profile_id=" + dataProfileID(f["profile"])
		}
		if on["mine"] {
			path += "&mine=true"
		}
		check(call("GET", path, nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range anyList(r["items"]) {
			m := it.(map[string]any)
			sql := strings.Join(strings.Fields(s(m["sql"])), " ")
			if len(sql) > 60 {
				sql = sql[:57] + "..."
			}
			rows = append(rows, []string{s(m["id"]), s(m["profile"]), s(m["kind"]), s(m["status"]), s(m["requested_by"]), s(m["row_count"]), sql})
		}
		table([]string{"ID", "PROFILE", "KIND", "STATUS", "BY", "ROWS", "SQL"}, rows)
	case "approve", "reject", "cancel":
		if len(pos) != 1 {
			usageData()
		}
		check(call("POST", org()+"/data/queries/"+pos[0]+"/"+args[0], map[string]any{"note": f["note"]}, &r))
		fmt.Println(args[0]+"d", pos[0], "→", s(r["query"].(map[string]any)["status"]))
	case "export":
		if len(pos) != 1 {
			usageData()
		}
		body := getText(org() + "/data/queries/" + pos[0] + "/export")
		if out := f["o"]; out != "" {
			check(os.WriteFile(out, body, 0o600))
			fmt.Println("wrote", out)
			return
		}
		os.Stdout.Write(body)
	case "import":
		if len(pos) != 3 {
			usageData()
		}
		st := strings.SplitN(pos[1], ".", 2)
		if len(st) != 2 {
			usageData()
		}
		data, err := os.ReadFile(pos[2])
		check(err)
		check(call("POST", org()+"/data/profiles/"+dataProfileID(pos[0])+"/imports", map[string]any{"schema": st[0], "table": st[1], "csv": string(data),
			"reason": f["reason"], "null_empty": on["null-empty"]}, &r))
		fmt.Println("import submitted for approval:", s(r["query"].(map[string]any)["id"]))
	case "classify":
		if len(pos) != 3 {
			usageData()
		}
		c := strings.SplitN(pos[1], ".", 3)
		if len(c) != 3 {
			usageData()
		}
		check(call("PUT", org()+"/data/profiles/"+dataProfileID(pos[0])+"/classifications", map[string]any{"schema": c[0], "table": c[1], "column": c[2], "class": pos[2]}, &r))
		fmt.Println("classified", pos[1], "as", pos[2])
	case "check":
		if len(pos) != 1 {
			usageData()
		}
		check(call("POST", org()+"/data/classify", map[string]any{"sql": pos[0]}, &r))
		c := r["classification"].(map[string]any)
		fmt.Printf("%s (%s) destructive=%v\n", s(c["kind"]), s(c["statement"]), c["destructive"])
		for _, w := range anyList(c["warnings"]) {
			fmt.Println("!", s(w))
		}
	default:
		usageData()
	}
}

func urlq(v string) string { return strings.ReplaceAll(strings.ReplaceAll(v, "%", "%25"), " ", "%20") }

// getText downloads a non-JSON body.
func getText(path string) []byte {
	req, err := http.NewRequest("GET", strings.TrimRight(cfg.URL, "/")+path, nil)
	check(err)
	if cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.Token)
	}
	req.Header.Set("User-Agent", "aeth/"+version)
	resp, err := (&http.Client{Timeout: 5 * time.Minute}).Do(req)
	check(err)
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		die("GET %s: %d %s", path, resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return b
}
