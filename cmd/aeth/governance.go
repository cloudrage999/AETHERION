package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"strconv"
)

// cmdGovern updates the governance record of an entity.
func cmdGovern(args []string) {
	need(args, 1, "aeth govern ENTITY_ID [--owner O] [--class C] [--mode M] [--project ID] [--region R] [--zone Z] [--residency X] [--desired JSON]")
	id := args[0]
	fs := flag.NewFlagSet("govern", flag.ExitOnError)
	owner := fs.String("owner", "", "owner reference, e.g. team:payments")
	class := fs.String("class", "", "public|internal|confidential|restricted")
	mode := fs.String("mode", "", "managed|observed|external|imported|retired")
	project := fs.String("project", "", "project id")
	region := fs.String("region", "", "region")
	zone := fs.String("zone", "", "zone")
	res := fs.String("residency", "", "data residency jurisdiction")
	desired := fs.String("desired", "", `desired state JSON, e.g. {"lifecycle_state":"active"}; "null" clears it`)
	_ = fs.Parse(args[1:])
	body := map[string]any{}
	set := func(k, v string) {
		if v != "" {
			body[k] = v
		}
	}
	set("owner_ref", *owner)
	set("classification", *class)
	set("management_mode", *mode)
	set("project_id", *project)
	if *region != "" || *zone != "" || *res != "" {
		body["location"] = map[string]any{"region": *region, "zone": *zone, "residency": *res}
	}
	if *desired != "" {
		var v any
		if err := json.Unmarshal([]byte(*desired), &v); err != nil {
			die("--desired: %v", err)
		}
		body["desired_state"] = v
	}
	if len(body) == 0 {
		var r map[string]any
		check(call("GET", org()+"/entities/"+id+"/governance", nil, &r))
		printGov(r)
		return
	}
	var r map[string]any
	check(call("PATCH", org()+"/entities/"+id, body, &r))
	printGov(r)
}

func printGov(r map[string]any) {
	if jsonOut {
		printJSON(r)
		return
	}
	l, _ := r["location"].(map[string]any)
	fmt.Printf("owner %s  mode %s  class %s (%s)\nlocation region=%s zone=%s residency=%s\n", s(r["owner_ref"]), s(r["management_mode"]),
		s(r["classification"]), s(r["classification_source"]), s(l["region"]), s(l["zone"]), s(l["residency"]))
}

func cmdDrift(args []string) {
	if len(args) >= 2 && args[0] == "fix" {
		body := map[string]any{}
		if len(args) > 2 {
			body["environment"] = args[2]
		}
		var r map[string]any
		check(call("POST", org()+"/entities/"+args[1]+"/remediate", body, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		c := r["change"].(map[string]any)
		fmt.Printf("change %s (%s) opened: %s\n", s(c["id"]), s(c["status"]), s(c["title"]))
		return
	}
	var r map[string]any
	check(call("GET", org()+"/drift", nil, &r))
	if jsonOut {
		printJSON(r)
		return
	}
	var rows [][]string
	for _, it := range r["items"].([]any) {
		m := it.(map[string]any)
		fix := "manual"
		if m["automatable"] == true {
			fix = s(m["operation"])
		}
		rows = append(rows, []string{s(m["entity_id"]), s(m["type"]), s(m["name"]), strconv.Itoa(len(m["fields"].([]any))), fix})
	}
	table([]string{"ENTITY", "TYPE", "NAME", "FIELDS", "REMEDIATION"}, rows)
}

func cmdHealth() {
	var r map[string]any
	check(call("GET", org()+"/graph/health", nil, &r))
	if jsonOut {
		printJSON(r)
		return
	}
	c := r["coverage"].(map[string]any)
	fmt.Printf("graph health %s/100: %s live entities, owner %s%%, project %s%%, classified %s%%, %s relationships (avg confidence %s)\n",
		s(r["score"]), s(c["live"]), s(c["owner_pct"]), s(c["project_pct"]), s(c["classified_pct"]), s(c["relationships"]), s(c["avg_confidence"]))
	var rows [][]string
	for _, it := range r["connections"].([]any) {
		m := it.(map[string]any)
		st := "fresh"
		if m["stale"] == true {
			st = "STALE"
		}
		rows = append(rows, []string{s(m["name"]), s(m["provider"]), s(m["entities"]), s(m["last_discovery_at"]), st})
	}
	table([]string{"CONNECTION", "PROVIDER", "ENTITIES", "LAST DISCOVERY", ""}, rows)
}

func cmdRetention(args []string) {
	switch {
	case len(args) >= 3 && args[0] == "set":
		days, err := strconv.Atoi(args[2])
		if err != nil {
			die("days must be a number")
		}
		var r map[string]any
		check(call("PUT", org()+"/retention-policies", map[string]any{"classification": args[1], "history_days": days}, &r))
		fmt.Printf("%s history kept %s days\n", s(r["classification"]), s(r["history_days"]))
	case len(args) >= 1 && args[0] == "apply":
		var r map[string]any
		check(call("POST", org()+"/retention-policies/apply", nil, &r))
		printJSON(r["pruned"])
	default:
		var r map[string]any
		check(call("GET", org()+"/retention-policies", nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range r["items"].([]any) {
			m := it.(map[string]any)
			rows = append(rows, []string{s(m["classification"]), s(m["history_days"]), s(m["last_applied_at"]), s(m["last_pruned"])})
		}
		table([]string{"CLASSIFICATION", "DAYS", "LAST APPLIED", "PRUNED"}, rows)
	}
}
