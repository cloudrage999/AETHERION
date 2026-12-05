package main

import (
	"fmt"
	"net/url"
	"os"
	"strings"
)

func usageMemory() {
	fmt.Fprintln(os.Stderr, `usage:
  aeth search QUERY [--kind K]
  aeth decisions [--status S] [--tag T] · aeth decision show ID
  aeth decision add TITLE [--status proposed|accepted] [--context T] [--decision T] [--consequences T] [--affects KIND:ID] [--tags a,b]
  aeth decision accept|reject|deprecate ID · aeth decision supersede ID TITLE [--decision T]
  aeth lessons [--tag T] · aeth lesson add TITLE [--body T] · aeth lessons import
  aeth link FROM_KIND:ID RELATION TO_KIND:ID [--note T] · aeth graph KIND:ID [--depth N]
  aeth timeline entity|service ID [--from RFC3339] [--to RFC3339]
  aeth compare ENTITY_ID AT1 [AT2]
  aeth reconstruct INCIDENT_ID
  aeth evolution detect · aeth evolution findings [--detector D] [--status S]
  aeth spof set FINDING_ID [--failure-mode T] [--detection T] [--degraded T] [--recovery T] · aeth evolution accept FINDING_ID --note T
  aeth unknowns [--status S] · aeth unknown add DESCRIPTION [--impact T] · aeth unknown ack|resolve|reopen ID [--note T]
  aeth integrations`)
	os.Exit(2)
}

func kindID(v string) (string, string) {
	k, id, ok := strings.Cut(v, ":")
	if !ok {
		usageMemory()
	}
	return k, id
}

func qs(f map[string]string, keys ...string) string {
	q := url.Values{}
	for _, k := range keys {
		if f[k] != "" {
			q.Set(strings.ReplaceAll(k, "-", "_"), f[k])
		}
	}
	return q.Encode()
}

func cmdSearch(args []string) {
	f, pos := ffFlags(args)
	if len(pos) == 0 {
		usageMemory()
	}
	q := url.Values{"q": {strings.Join(pos, " ")}}
	if f["kind"] != "" {
		q.Set("kind", f["kind"])
	}
	var r map[string]any
	check(call("GET", org()+"/search?"+q.Encode(), nil, &r))
	if jsonOut {
		printJSON(r)
		return
	}
	var rows [][]string
	for _, it := range anyList(r["items"]) {
		m := it.(map[string]any)
		rows = append(rows, []string{s(m["kind"]), s(m["title"]), s(m["subtitle"]), s(m["status"]), short(m["id"])})
	}
	table([]string{"KIND", "TITLE", "DETAIL", "STATUS", "ID"}, rows)
}

func cmdDecisions(args []string) {
	f, _ := ffFlags(args)
	var r map[string]any
	check(call("GET", org()+"/decisions?"+qs(f, "status", "tag"), nil, &r))
	if jsonOut {
		printJSON(r)
		return
	}
	var rows [][]string
	for _, it := range anyList(r["items"]) {
		m := it.(map[string]any)
		due := ""
		if m["review_due"] == true {
			due = "review due"
		}
		rows = append(rows, []string{fmt.Sprintf("ADR-%v", m["number"]), s(m["title"]), s(m["status"]), due, short(m["id"])})
	}
	table([]string{"ADR", "TITLE", "STATUS", "", "ID"}, rows)
}

func cmdDecision(args []string) {
	if len(args) < 2 {
		usageMemory()
	}
	f, pos := ffFlags(args[1:])
	var r map[string]any
	body := func() map[string]any {
		b := map[string]any{}
		for _, k := range []string{"status", "context", "decision", "consequences"} {
			if f[k] != "" {
				b[k] = f[k]
			}
		}
		if f["tags"] != "" {
			b["tags"] = strings.Split(f["tags"], ",")
		}
		if f["affects"] != "" {
			k, id := kindID(f["affects"])
			b["links"] = []map[string]any{{"relation": "affects", "to_kind": k, "to_id": id}}
		}
		return b
	}
	switch args[0] {
	case "show":
		check(call("GET", org()+"/decisions/"+pos[0], nil, &r))
		printJSON(r["decision"])
	case "add":
		b := body()
		b["title"] = pos[0]
		check(call("POST", org()+"/decisions", b, &r))
		fmt.Printf("ADR-%v recorded (%s)\n", r["decision"].(map[string]any)["number"], s(r["decision"].(map[string]any)["status"]))
	case "accept", "reject", "deprecate":
		st := map[string]string{"accept": "accepted", "reject": "rejected", "deprecate": "deprecated"}[args[0]]
		check(call("PATCH", org()+"/decisions/"+pos[0], map[string]any{"status": st}, &r))
		fmt.Println("decision", st)
	case "supersede":
		if len(pos) != 2 {
			usageMemory()
		}
		b := body()
		b["title"] = pos[1]
		check(call("POST", org()+"/decisions/"+pos[0]+"/supersede", b, &r))
		fmt.Printf("superseded by ADR-%v\n", r["decision"].(map[string]any)["number"])
	default:
		usageMemory()
	}
}

func cmdLessons(args []string) {
	var r map[string]any
	if len(args) > 0 && args[0] == "import" {
		check(call("POST", org()+"/lessons/import-postmortems", nil, &r))
		fmt.Printf("imported %v lesson(s) from postmortems\n", r["imported"])
		return
	}
	f, _ := ffFlags(args)
	check(call("GET", org()+"/lessons?"+qs(f, "tag"), nil, &r))
	if jsonOut {
		printJSON(r)
		return
	}
	var rows [][]string
	for _, it := range anyList(r["items"]) {
		m := it.(map[string]any)
		rows = append(rows, []string{s(m["title"]), s(m["source_kind"]), strings.Join(strs(m["tags"]), ","), short(m["id"])})
	}
	table([]string{"LESSON", "SOURCE", "TAGS", "ID"}, rows)
}

func strs(v any) []string {
	out := []string{}
	for _, x := range anyList(v) {
		out = append(out, s(x))
	}
	return out
}

func cmdLesson(args []string) {
	if len(args) < 2 || args[0] != "add" {
		usageMemory()
	}
	f, pos := ffFlags(args[1:])
	var r map[string]any
	check(call("POST", org()+"/lessons", map[string]any{"title": pos[0], "body": f["body"]}, &r))
	fmt.Println("lesson recorded", short(r["lesson"].(map[string]any)["id"]))
}

func cmdLink(args []string) {
	f, pos := ffFlags(args)
	if len(pos) != 3 {
		usageMemory()
	}
	fk, fid := kindID(pos[0])
	tk, tid := kindID(pos[2])
	var r map[string]any
	check(call("POST", org()+"/memory/links", map[string]any{"from_kind": fk, "from_id": fid, "relation": pos[1], "to_kind": tk, "to_id": tid, "note": f["note"]}, &r))
	fmt.Println("linked")
}

func cmdGraph(args []string) {
	f, pos := ffFlags(args)
	if len(pos) != 1 {
		usageMemory()
	}
	k, id := kindID(pos[0])
	q := url.Values{"kind": {k}, "id": {id}}
	if f["depth"] != "" {
		q.Set("depth", f["depth"])
	}
	var r map[string]any
	check(call("GET", org()+"/memory/graph?"+q.Encode(), nil, &r))
	if jsonOut {
		printJSON(r)
		return
	}
	titles := map[string]string{}
	for _, n := range anyList(r["nodes"]) {
		m := n.(map[string]any)
		titles[s(m["kind"])+":"+s(m["id"])] = s(m["kind"]) + " " + s(m["title"])
	}
	for _, e := range anyList(r["edges"]) {
		m := e.(map[string]any)
		fmt.Printf("%s  --%s-->  %s   [%s]\n", titles[s(m["from"])], s(m["relation"]), titles[s(m["to"])], s(m["source"]))
	}
}

func printEvents(items []any) {
	for _, it := range items {
		m := it.(map[string]any)
		line := fmt.Sprintf("%s  %-15s %s", s(m["at"]), s(m["kind"]), s(m["title"]))
		if m["subject"] != nil {
			line += "  (" + s(m["subject"]) + ")"
		}
		if m["status"] != nil {
			line += "  [" + s(m["status"]) + "]"
		}
		fmt.Println(line)
		for _, c := range anyList(m["changes"]) {
			cm := c.(map[string]any)
			fmt.Printf("      %s: %v → %v\n", s(cm["path"]), cm["before"], cm["after"])
		}
	}
}

func cmdTimeline(args []string) {
	f, pos := ffFlags(args)
	if len(pos) != 2 {
		usageMemory()
	}
	q := url.Values{"kind": {pos[0]}, "id": {pos[1]}}
	for _, k := range []string{"from", "to"} {
		if f[k] != "" {
			q.Set(k, f[k])
		}
	}
	var r map[string]any
	check(call("GET", org()+"/timeline?"+q.Encode(), nil, &r))
	if jsonOut {
		printJSON(r)
		return
	}
	printEvents(anyList(r["items"]))
}

func cmdCompare(args []string) {
	if len(args) < 2 {
		usageMemory()
	}
	q := url.Values{"at1": {args[1]}}
	if len(args) > 2 {
		q.Set("at2", args[2])
	}
	var r map[string]any
	check(call("GET", org()+"/entities/"+args[0]+"/compare?"+q.Encode(), nil, &r))
	if jsonOut {
		printJSON(r)
		return
	}
	for _, c := range anyList(r["changes"]) {
		m := c.(map[string]any)
		fmt.Printf("%s: %v → %v\n", s(m["path"]), m["before"], m["after"])
	}
	fmt.Printf("%d event(s) in between\n", len(anyList(r["events_between"])))
}

func cmdReconstruct(args []string) {
	if len(args) != 1 {
		usageMemory()
	}
	var r map[string]any
	check(call("GET", org()+"/incidents/"+args[0]+"/reconstruction", nil, &r))
	if jsonOut {
		printJSON(r)
		return
	}
	fmt.Println(s(r["title"]))
	fmt.Println("\ncandidate causes:")
	for _, c := range anyList(r["candidate_causes"]) {
		m := c.(map[string]any)
		fmt.Printf("  - %s: %s\n", s(m["title"]), s(m["reason"]))
	}
	for _, c := range anyList(r["counterfactuals"]) {
		fmt.Println("counterfactual:", s(c))
	}
	fmt.Println("\ntimeline:")
	printEvents(anyList(r["timeline"]))
	for _, l := range anyList(r["limitations"]) {
		fmt.Println("limitation:", s(l))
	}
}

func cmdEvolution(args []string) {
	if len(args) == 0 {
		usageMemory()
	}
	f, pos := ffFlags(args[1:])
	var r map[string]any
	switch args[0] {
	case "detect":
		check(call("POST", org()+"/evolution/detect", nil, &r))
		printJSON(r)
	case "findings":
		check(call("GET", org()+"/evolution/findings?"+qs(f, "detector", "status"), nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range anyList(r["items"]) {
			m := it.(map[string]any)
			rows = append(rows, []string{s(m["severity"]), s(m["detector"]), s(m["title"]), s(m["status"]), short(m["id"])})
		}
		table([]string{"SEVERITY", "DETECTOR", "FINDING", "STATUS", "ID"}, rows)
	case "accept":
		if len(pos) != 1 {
			usageMemory()
		}
		check(call("PATCH", org()+"/evolution/findings/"+pos[0], map[string]any{"status": "accepted", "note": f["note"]}, &r))
		fmt.Println("accepted")
	default:
		usageMemory()
	}
}

func cmdSpof(args []string) {
	if len(args) < 2 || args[0] != "set" {
		usageMemory()
	}
	f, pos := ffFlags(args[1:])
	b := map[string]any{}
	for flag, key := range map[string]string{"failure-mode": "failure_mode", "detection": "detection", "degraded": "degraded_behavior", "recovery": "recovery"} {
		if f[flag] != "" {
			b[key] = f[flag]
		}
	}
	var r map[string]any
	check(call("PATCH", org()+"/evolution/findings/"+pos[0], b, &r))
	fmt.Println("register updated")
}

func cmdUnknowns(args []string) {
	f, _ := ffFlags(args)
	var r map[string]any
	check(call("GET", org()+"/unknowns?"+qs(f, "status"), nil, &r))
	if jsonOut {
		printJSON(r)
		return
	}
	var rows [][]string
	for _, it := range anyList(r["items"]) {
		m := it.(map[string]any)
		rows = append(rows, []string{s(m["kind"]), s(m["description"]), s(m["status"]), s(m["detected_by"]), short(m["id"])})
	}
	table([]string{"KIND", "UNKNOWN", "STATUS", "BY", "ID"}, rows)
}

func cmdUnknown(args []string) {
	if len(args) < 2 {
		usageMemory()
	}
	f, pos := ffFlags(args[1:])
	var r map[string]any
	switch args[0] {
	case "add":
		check(call("POST", org()+"/unknowns", map[string]any{"description": pos[0], "impact": f["impact"]}, &r))
		fmt.Println("recorded", short(r["unknown"].(map[string]any)["id"]))
	case "ack", "resolve", "reopen":
		st := map[string]string{"ack": "acknowledged", "resolve": "resolved", "reopen": "open"}[args[0]]
		check(call("POST", org()+"/unknowns/"+pos[0]+"/status", map[string]any{"status": st, "note": f["note"]}, &r))
		fmt.Println(st)
	default:
		usageMemory()
	}
}

func cmdIntegrations(args []string) {
	var r map[string]any
	check(call("GET", org()+"/integrations/health", nil, &r))
	if jsonOut {
		printJSON(r)
		return
	}
	var rows [][]string
	for _, it := range anyList(r["items"]) {
		m := it.(map[string]any)
		rows = append(rows, []string{s(m["kind"]), s(m["name"]), s(m["provider"]), s(m["score"]), s(m["level"]), strings.Join(strs(m["reasons"]), "; ")})
	}
	table([]string{"KIND", "NAME", "PROVIDER", "SCORE", "LEVEL", "WHY"}, rows)
	fmt.Printf("overall %v/100\n", r["score"])
}
