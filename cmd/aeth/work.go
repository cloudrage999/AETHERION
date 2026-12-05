package main

import (
	"fmt"
	"os"
	"strings"
)

func usageWork() {
	fmt.Fprintln(os.Stderr, `usage:
  aeth work list [--status S] [--type T] [--q TEXT] [--mine] · aeth work show KEY
  aeth work add "TITLE" [--type story] [--priority p2] [--parent EPIC] [--estimate N] [--sprint ID] [--assignee USER_ID]
  aeth work set KEY STATUS · aeth work assign KEY USER_ID · aeth work block KEY DEPENDS_ON
  aeth work comment KEY "TEXT" [--decision] · aeth work trace KEY · aeth work approvals
  aeth work board · aeth work roadmap · aeth work gantt · aeth work sprints · aeth work velocity · aeth work decisions
  aeth kb list [--kind runbook] [--q TEXT] · aeth kb show SLUG [--version N] · aeth kb export [FILE.zip]`)
	os.Exit(2)
}

func cmdWork(args []string) {
	if len(args) == 0 {
		usageWork()
	}
	on, args := boolFlags(args, "mine", "decision")
	f, pos := ffFlags(args[1:])
	w := org() + "/work"
	var r map[string]any
	itemRows := func(items []any) {
		var rows [][]string
		for _, it := range items {
			m := it.(map[string]any)
			rows = append(rows, []string{s(m["key"]), s(m["type"]), s(m["status"]), s(m["priority"]), s(m["assignee"]), s(m["estimate"]), s(m["title"])})
		}
		table([]string{"KEY", "TYPE", "STATUS", "PRI", "ASSIGNEE", "PTS", "TITLE"}, rows)
	}
	switch args[0] {
	case "list":
		q := "?status=" + f["status"] + "&type=" + f["type"] + "&q=" + urlq(f["q"])
		if on["mine"] {
			q += "&mine=true"
		}
		check(call("GET", w+"/items"+q, nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		itemRows(anyList(r["items"]))
	case "show":
		if len(pos) != 1 {
			usageWork()
		}
		check(call("GET", w+"/items/"+pos[0], nil, &r))
		printJSON(r["item"])
	case "add":
		if len(pos) != 1 {
			usageWork()
		}
		b := map[string]any{"title": pos[0], "type": f["type"]}
		if f["priority"] != "" {
			b["priority"] = f["priority"]
		}
		if f["estimate"] != "" {
			b["estimate"] = numArg(f["estimate"])
		}
		if f["parent"] != "" {
			var p map[string]any
			check(call("GET", w+"/items/"+f["parent"], nil, &p))
			b["parent_id"] = p["item"].(map[string]any)["id"]
		}
		for k, v := range map[string]string{"sprint": "sprint_id", "assignee": "assignee_id"} {
			if f[k] != "" {
				b[v] = f[k]
			}
		}
		check(call("POST", w+"/items", b, &r))
		fmt.Println("created", s(r["item"].(map[string]any)["key"]))
	case "set", "assign":
		if len(pos) != 2 {
			usageWork()
		}
		b := map[string]any{"status": pos[1]}
		if args[0] == "assign" {
			b = map[string]any{"assignee_id": pos[1]}
		}
		check(call("PATCH", w+"/items/"+pos[0], b, &r))
		it := r["item"].(map[string]any)
		fmt.Println(s(it["key"]), s(it["status"]), s(it["assignee"]))
	case "block":
		if len(pos) != 2 {
			usageWork()
		}
		check(call("PUT", w+"/items/"+pos[0]+"/dependencies/"+pos[1], nil, &r))
		fmt.Println(pos[0], "now depends on", pos[1])
	case "comment":
		if len(pos) != 2 {
			usageWork()
		}
		kind := "comment"
		if on["decision"] {
			kind = "decision"
		}
		check(call("POST", w+"/items/"+pos[0]+"/comments", map[string]any{"body": pos[1], "kind": kind}, &r))
		fmt.Println("added", kind)
	case "trace":
		if len(pos) != 1 {
			usageWork()
		}
		check(call("GET", w+"/items/"+pos[0]+"/trace", nil, &r))
		printJSON(r)
	case "approvals":
		check(call("GET", w+"/approvals", nil, &r))
		var rows [][]string
		for _, it := range anyList(r["items"]) {
			m := it.(map[string]any)
			rows = append(rows, []string{s(m["id"]), s(m["item"]), s(m["requested_by"]), s(m["note"])})
		}
		table([]string{"ID", "ITEM", "REQUESTED BY", "NOTE"}, rows)
	case "board":
		check(call("GET", w+"/board", nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		for _, c := range anyList(r["columns"]) {
			cm := c.(map[string]any)
			if cm["count"].(float64) == 0 {
				continue
			}
			fmt.Printf("== %s (%v items, %v pts)\n", strings.ToUpper(s(cm["status"])), cm["count"], cm["points"])
			for _, it := range anyList(cm["items"]) {
				m := it.(map[string]any)
				fmt.Printf("   %-10s %s\n", s(m["key"]), s(m["title"]))
			}
		}
	case "roadmap", "gantt", "velocity", "decisions", "sprints":
		path := map[string]string{"sprints": "/sprints"}[args[0]]
		if path == "" {
			path = "/" + args[0]
		}
		check(call("GET", w+path, nil, &r))
		printJSON(r)
	default:
		usageWork()
	}
}

func cmdKB(args []string) {
	if len(args) == 0 {
		usageWork()
	}
	f, pos := ffFlags(args[1:])
	k := org() + "/knowledge"
	var r map[string]any
	switch args[0] {
	case "list", "search":
		check(call("GET", k+"?kind="+f["kind"]+"&q="+urlq(f["q"]+strings.Join(pos, " ")), nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range anyList(r["items"]) {
			m := it.(map[string]any)
			rows = append(rows, []string{s(m["slug"]), s(m["kind"]), s(m["status"]), "v" + s(m["version"]), s(m["title"]), s(m["snippet"])})
		}
		table([]string{"SLUG", "KIND", "STATUS", "VER", "TITLE", "MATCH"}, rows)
	case "show":
		if len(pos) != 1 {
			usageWork()
		}
		q := ""
		if f["version"] != "" {
			q = "?version=" + f["version"]
		}
		check(call("GET", k+"/"+pos[0]+q, nil, &r))
		d := r["doc"].(map[string]any)
		fmt.Printf("%s (v%v, %s)\n\n%s\n", s(d["title"]), d["version"], s(d["status"]), s(d["body"]))
	case "export":
		data := getText(org() + "/knowledge-export/mkdocs")
		out := "knowledge-mkdocs.zip"
		if len(pos) == 1 {
			out = pos[0]
		}
		check(os.WriteFile(out, data, 0o600))
		fmt.Println("wrote", out)
	default:
		usageWork()
	}
}
