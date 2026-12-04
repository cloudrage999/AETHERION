package main

import (
	"fmt"
	"strings"
)

func cmdResources(args []string) {
	if len(args) == 0 || args[0] == "list" {
		var r map[string]any
		check(call("GET", org()+"/resources", nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range r["items"].([]any) {
			m := it.(map[string]any)
			cap := s(m["active_allocations"])
			if m["max_allocations"] != nil {
				cap += "/" + s(m["max_allocations"])
			}
			rows = append(rows, []string{s(m["id"]), s(m["name"]), s(m["kind"]), s(m["owner_party"]), s(m["availability"]), cap, s(m["live_environments"])})
		}
		table([]string{"ID", "NAME", "KIND", "OWNER", "AVAILABILITY", "ALLOCATED", "LIVE ENVS"}, rows)
		return
	}
	switch args[0] {
	case "show":
		need(args, 2, "aeth resources show ID")
		var r map[string]any
		check(call("GET", org()+"/resources/"+args[1], nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		rt := r["rights"].(map[string]any)
		fmt.Printf("%s (%s) owner %s  %s\n  rights: IP=%s  data=%s  infrastructure=%s\n", s(r["name"]), s(r["kind"]), s(r["owner_party"]), s(r["availability"]),
			s(rt["ip"]), s(rt["data"]), s(rt["infrastructure"]))
		if u, ok := r["usage"].(map[string]any); ok {
			fmt.Printf("  last %s days: %s changes, %s succeeded, %s failed\n", s(u["window_days"]), s(u["changes"]), s(u["succeeded"]), s(u["failed"]))
		}
		var rows [][]string
		for _, it := range r["allocations"].([]any) {
			m := it.(map[string]any)
			rows = append(rows, []string{s(m["id"]), s(m["project_slug"]), s(m["status"]), s(m["live_environments"]), s(m["purpose"])})
		}
		table([]string{"ALLOCATION", "PROJECT", "STATUS", "LIVE ENVS", "PURPOSE"}, rows)
	case "request":
		need(args, 4, "aeth resources request RESOURCE_ID PROJECT_ID PURPOSE...")
		var r map[string]any
		check(call("POST", org()+"/resources/"+args[1]+"/allocations", map[string]any{"project_id": args[2], "purpose": strings.Join(args[3:], " ")}, &r))
		fmt.Printf("allocation %s requested; another person must approve it\n", s(r["id"]))
	case "approve", "reject", "reclaim":
		need(args, 2, "aeth resources "+args[0]+" ALLOCATION_ID [note...]")
		key := "note"
		if args[0] == "reclaim" {
			key = "reason"
		}
		var r map[string]any
		check(call("POST", org()+"/resource-allocations/"+args[1]+"/"+args[0], map[string]any{key: strings.Join(args[2:], " ")}, &r))
		fmt.Printf("allocation %s %s\n", s(r["id"]), s(r["status"]))
	case "retire":
		need(args, 2, "aeth resources retire ID [reason...]")
		var r map[string]any
		check(call("POST", org()+"/resources/"+args[1]+"/retire", map[string]any{"reason": strings.Join(args[2:], " ")}, &r))
		fmt.Printf("resource %s %s\n", s(r["name"]), s(r["status"]))
	default:
		die("usage: aeth resources [list|show ID|request RES PROJECT PURPOSE|approve|reject|reclaim ALLOCATION [note]|retire ID [reason]]")
	}
}
