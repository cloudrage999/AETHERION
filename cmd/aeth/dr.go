package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

func usageDR() {
	fmt.Fprintln(os.Stderr, `usage:
  aeth dr plans                                                       DR plans, last drill, next due
  aeth dr create NAME --policies ID[,ID] --rpo MIN --rto MIN [--runbook ID] [--every DAYS]
  aeth dr show PLAN_ID                                                plan and its drills
  aeth dr drill PLAN_ID [--wait]                                      start a drill (isolated restores)
  aeth dr result DRILL_ID                                             per-policy RPO/RTO and evidence`)
	os.Exit(2)
}

func printDrill(d map[string]any) {
	if jsonOut {
		printJSON(d)
		return
	}
	var rows [][]string
	for _, it := range anyList(d["items"]) {
		m := it.(map[string]any)
		rows = append(rows, []string{s(m["policy"]), s(m["status"]), s(m["rpo_achieved_minutes"]), s(m["rpo_met"]), s(m["rto_achieved_seconds"]), s(m["rto_met"]), s(m["detail"])})
	}
	table([]string{"POLICY", "STATUS", "RPO MIN", "RPO MET", "RTO S", "RTO MET", "DETAIL"}, rows)
	fmt.Printf("drill %s: %s (evidence %s)\n", s(d["id"]), s(d["status"]), s(d["evidence_id"]))
}

func cmdDR(args []string) {
	if len(args) == 0 {
		usageDR()
	}
	var r map[string]any
	switch args[0] {
	case "plans":
		check(call("GET", org()+"/dr/plans", nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range anyList(r["items"]) {
			m := it.(map[string]any)
			last := "-"
			if ld, ok := m["last_drill"].(map[string]any); ok {
				last = s(ld["status"])
			}
			rows = append(rows, []string{s(m["id"]), s(m["name"]), s(m["rpo_minutes"]), s(m["rto_minutes"]), last, s(m["next_drill_due"]), s(m["drill_overdue"])})
		}
		table([]string{"ID", "NAME", "RPO", "RTO", "LAST DRILL", "NEXT DUE", "OVERDUE"}, rows)
	case "create":
		if len(args) < 2 {
			usageDR()
		}
		body := map[string]any{"name": args[1]}
		for i := 2; i+1 < len(args); i += 2 {
			v := args[i+1]
			n, _ := strconv.Atoi(v)
			switch args[i] {
			case "--policies":
				body["policy_ids"] = strings.Split(v, ",")
			case "--rpo":
				body["rpo_minutes"] = n
			case "--rto":
				body["rto_minutes"] = n
			case "--every":
				body["drill_interval_days"] = n
			case "--runbook":
				body["runbook_id"] = v
			default:
				usageDR()
			}
		}
		check(call("POST", org()+"/dr/plans", body, &r))
		p := r["plan"].(map[string]any)
		if jsonOut {
			printJSON(p)
			return
		}
		fmt.Printf("plan %s created (%s)\n", s(p["name"]), s(p["id"]))
	case "show":
		if len(args) < 2 {
			usageDR()
		}
		check(call("GET", org()+"/dr/plans/"+args[1], nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		p := r["plan"].(map[string]any)
		fmt.Printf("%s: RPO %s min, RTO %s min, drill every %s days, next due %s\n", s(p["name"]), s(p["rpo_minutes"]), s(p["rto_minutes"]), s(p["drill_interval_days"]), s(p["next_drill_due"]))
		var rows [][]string
		for _, it := range anyList(r["drills"]) {
			m := it.(map[string]any)
			rows = append(rows, []string{s(m["id"]), s(m["status"]), s(m["started_at"]), s(m["finished_at"])})
		}
		table([]string{"DRILL", "STATUS", "STARTED", "FINISHED"}, rows)
	case "drill":
		if len(args) < 2 {
			usageDR()
		}
		check(call("POST", org()+"/dr/plans/"+args[1]+"/drills", nil, &r))
		d := r["drill"].(map[string]any)
		if len(args) > 2 && args[2] == "--wait" {
			for deadline := time.Now().Add(time.Hour); d["status"] == "running" && time.Now().Before(deadline); {
				time.Sleep(2 * time.Second)
				check(call("GET", org()+"/dr/drills/"+s(d["id"]), nil, &r))
				d = r["drill"].(map[string]any)
			}
		}
		printDrill(d)
	case "result":
		if len(args) < 2 {
			usageDR()
		}
		check(call("GET", org()+"/dr/drills/"+args[1], nil, &r))
		printDrill(r["drill"].(map[string]any))
	default:
		usageDR()
	}
}
