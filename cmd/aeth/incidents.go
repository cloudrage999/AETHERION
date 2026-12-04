package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
)

func usageIncidents() {
	fmt.Fprintln(os.Stderr, `usage:
  aeth incidents [list] [--open]                           incidents, newest first
  aeth incidents open TITLE... [--sev sev3] [--impact degraded] [--service ID]
  aeth incidents show ID                                   incident with timeline, alerts, actions and runbooks
  aeth incidents ack ID | mitigate ID | resolve ID [NOTE...]
  aeth incidents note ID TEXT...
  aeth incidents correlate ID [--hours 24]                 changes and upstream signals ranked with evidence
  aeth incidents close ID                                  close and record the evidence bundle
  aeth incidents postmortem ID                             start (or show) the postmortem
  aeth alerts [list] [--status firing]                     deduplicated alerts
  aeth alerts send TITLE... [--severity warning] [--service NAME] [--source api] [--label k=v]...
  aeth oncall                                              who is on call now
  aeth ops health                                          unified service health
  aeth ops services                                        operated services
  aeth ops sla SERVICE_ID [--months 3]
  aeth ops slos                                            SLOs with error budget state
  aeth ops tasks [--overdue] [--mine]`)
	os.Exit(2)
}

type labelFlags map[string]string

func (l labelFlags) String() string { return "" }
func (l labelFlags) Set(v string) error {
	k, val, ok := strings.Cut(v, "=")
	if !ok {
		return fmt.Errorf("label must be k=v")
	}
	l[k] = val
	return nil
}

func showJSON(r any) {
	b, _ := json.MarshalIndent(r, "", "  ")
	fmt.Println(string(b))
}

// cmdIncidents covers incidents.
func cmdIncidents(args []string) {
	sub := "list"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub, args = args[0], args[1:]
	}
	base := func(id string) string { return org() + "/incidents/" + id }
	switch sub {
	case "list":
		fs := flag.NewFlagSet("incidents list", flag.ExitOnError)
		open := fs.Bool("open", false, "only open incidents")
		parseInterspersed(fs, args)
		var r map[string]any
		check(call("GET", fmt.Sprintf("%s/incidents?open=%t", org(), *open), nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range anyList(r["items"]) {
			m := it.(map[string]any)
			rows = append(rows, []string{"#" + s(m["number"]), s(m["id"]), s(m["severity"]), s(m["status"]), s(m["impact"]), s(m["service"]), s(m["title"])})
		}
		table([]string{"NUMBER", "ID", "SEV", "STATUS", "IMPACT", "SERVICE", "TITLE"}, rows)
	case "open":
		fs := flag.NewFlagSet("incidents open", flag.ExitOnError)
		sev := fs.String("sev", "sev3", "severity sev1-sev4")
		impact := fs.String("impact", "degraded", "outage, degraded or none")
		svc := fs.String("service", "", "service id")
		pos := parseInterspersed(fs, args)
		if len(pos) == 0 {
			usageIncidents()
		}
		body := map[string]any{"title": strings.Join(pos, " "), "severity": *sev, "impact": *impact}
		if *svc != "" {
			body["service_id"] = *svc
		}
		var r map[string]any
		check(call("POST", org()+"/incidents", body, &r))
		i := r["incident"].(map[string]any)
		fmt.Printf("incident #%s opened (%s)\n", s(i["number"]), s(i["id"]))
	case "show", "correlate", "postmortem":
		if len(args) < 1 {
			usageIncidents()
		}
		path := map[string]string{"show": "", "correlate": "/correlation", "postmortem": "/postmortem"}[sub]
		if sub == "correlate" {
			fs := flag.NewFlagSet("incidents correlate", flag.ExitOnError)
			hours := fs.Int("hours", 24, "lookback in hours")
			pos := parseInterspersed(fs, args)
			if len(pos) != 1 {
				usageIncidents()
			}
			args = pos
			path = fmt.Sprintf("/correlation?lookback_hours=%d", *hours)
		}
		var r map[string]any
		if sub == "postmortem" {
			if err := call("GET", base(args[0])+path, nil, &r); err != nil {
				check(call("POST", base(args[0])+path, nil, &r))
			}
		} else {
			check(call("GET", base(args[0])+path, nil, &r))
		}
		if sub == "correlate" && !jsonOut {
			var rows [][]string
			for _, it := range anyList(r["hypotheses"]) {
				m := it.(map[string]any)
				ev := anyList(m["evidence"])
				first := ""
				if len(ev) > 0 {
					first = s(ev[0])
				}
				rows = append(rows, []string{fmt.Sprintf("%.2f", m["confidence"]), s(m["kind"]), s(m["title"]), first})
			}
			table([]string{"CONFIDENCE", "KIND", "TITLE", "EVIDENCE"}, rows)
			for _, u := range anyList(r["unknowns"]) {
				fmt.Println("unknown:", s(u))
			}
			return
		}
		showJSON(r)
	case "ack", "mitigate", "resolve":
		if len(args) < 1 {
			usageIncidents()
		}
		to := map[string]string{"ack": "acknowledged", "mitigate": "mitigated", "resolve": "resolved"}[sub]
		var r map[string]any
		check(call("POST", base(args[0])+"/status", map[string]any{"status": to, "note": strings.Join(args[1:], " ")}, &r))
		fmt.Printf("incident %s\n", s(r["incident"].(map[string]any)["status"]))
	case "note":
		if len(args) < 2 {
			usageIncidents()
		}
		check(call("POST", base(args[0])+"/notes", map[string]any{"body": strings.Join(args[1:], " ")}, nil))
		fmt.Println("note added")
	case "close":
		if len(args) < 1 {
			usageIncidents()
		}
		var r map[string]any
		check(call("POST", base(args[0])+"/close", nil, &r))
		fmt.Printf("incident closed; evidence %s\n", s(r["incident"].(map[string]any)["evidence_id"]))
	default:
		usageIncidents()
	}
}

// cmdAlerts covers alerts.
func cmdAlerts(args []string) {
	sub := "list"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub, args = args[0], args[1:]
	}
	switch sub {
	case "list":
		fs := flag.NewFlagSet("alerts list", flag.ExitOnError)
		status := fs.String("status", "", "firing, resolved or suppressed")
		parseInterspersed(fs, args)
		var r map[string]any
		check(call("GET", org()+"/alerts?status="+*status, nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range anyList(r["items"]) {
			m := it.(map[string]any)
			rows = append(rows, []string{s(m["id"]), s(m["severity"]), s(m["status"]), s(m["occurrences"]), s(m["source"]), s(m["service"]), s(m["title"])})
		}
		table([]string{"ID", "SEVERITY", "STATUS", "COUNT", "SOURCE", "SERVICE", "TITLE"}, rows)
	case "send":
		fs := flag.NewFlagSet("alerts send", flag.ExitOnError)
		sev := fs.String("severity", "warning", "info, warning, high or critical")
		svc := fs.String("service", "", "service name")
		src := fs.String("source", "api", "source system")
		labels := labelFlags{}
		fs.Var(labels, "label", "label k=v (repeatable)")
		pos := parseInterspersed(fs, args)
		if len(pos) == 0 {
			usageIncidents()
		}
		var r map[string]any
		check(call("POST", org()+"/alerts", map[string]any{"alerts": []any{map[string]any{"title": strings.Join(pos, " "), "severity": *sev,
			"service": *svc, "source": *src, "labels": map[string]string(labels)}}}, &r))
		res := anyList(r["results"])[0].(map[string]any)
		fmt.Printf("alert %s", s(res["action"]))
		if res["incident_id"] != nil {
			fmt.Printf("; incident %s", s(res["incident_id"]))
		}
		fmt.Println()
	default:
		usageIncidents()
	}
}

// cmdOnCall prints who is on call now.
func cmdOnCall(args []string) {
	var r map[string]any
	check(call("GET", org()+"/oncall/now", nil, &r))
	if jsonOut {
		printJSON(r)
		return
	}
	var rows [][]string
	for _, it := range anyList(r["items"]) {
		m := it.(map[string]any)
		rows = append(rows, []string{s(m["schedule"]), s(m["user_id"]), s(m["source"]), s(m["until"])})
	}
	table([]string{"SCHEDULE", "USER", "SOURCE", "UNTIL"}, rows)
}

// cmdOps covers services, health, SLOs, SLAs and tasks.
func cmdOps(args []string) {
	if len(args) == 0 {
		usageIncidents()
	}
	sub, args := args[0], args[1:]
	var r map[string]any
	switch sub {
	case "health":
		check(call("GET", org()+"/ops/health", nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range anyList(r["items"]) {
			m := it.(map[string]any)
			sig := anyList(m["signals"])
			first := ""
			if len(sig) > 0 {
				first = s(sig[0])
			}
			rows = append(rows, []string{s(m["name"]), "tier " + s(m["tier"]), s(m["state"]), s(m["open_incidents"]), s(m["firing_alerts"]), first})
		}
		table([]string{"SERVICE", "TIER", "STATE", "INCIDENTS", "ALERTS", "SIGNAL"}, rows)
	case "services":
		check(call("GET", org()+"/ops/services", nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range anyList(r["items"]) {
			m := it.(map[string]any)
			rows = append(rows, []string{s(m["id"]), s(m["name"]), "tier " + s(m["tier"]), s(m["team"]), s(m["entity"])})
		}
		table([]string{"ID", "NAME", "TIER", "TEAM", "ENTITY"}, rows)
	case "sla":
		fs := flag.NewFlagSet("ops sla", flag.ExitOnError)
		months := fs.Int("months", 3, "months to report")
		pos := parseInterspersed(fs, args)
		if len(pos) != 1 {
			usageIncidents()
		}
		check(call("GET", fmt.Sprintf("%s/ops/services/%s/sla?months=%d", org(), pos[0], *months), nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range anyList(r["months"]) {
			m := it.(map[string]any)
			rows = append(rows, []string{s(m["month"]), fmt.Sprintf("%.4f%%", m["attainment"]), s(m["downtime_minutes"]), s(m["met"]), s(m["partial"])})
		}
		table([]string{"MONTH", "ATTAINMENT", "DOWNTIME_MIN", "MET", "PARTIAL"}, rows)
	case "slos":
		check(call("GET", org()+"/slos", nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range anyList(r["items"]) {
			m := it.(map[string]any)
			st := m["status"].(map[string]any)
			rows = append(rows, []string{s(m["service"]), s(m["name"]), s(m["objective"]) + "%", s(st["state"]), s(st["attainment"]), s(st["budget_remaining_pct"])})
		}
		table([]string{"SERVICE", "SLO", "OBJECTIVE", "STATE", "ATTAINMENT", "BUDGET_LEFT_%"}, rows)
	case "tasks":
		fs := flag.NewFlagSet("ops tasks", flag.ExitOnError)
		overdue := fs.Bool("overdue", false, "only overdue")
		mine := fs.Bool("mine", false, "only mine")
		parseInterspersed(fs, args)
		check(call("GET", fmt.Sprintf("%s/ops-tasks?overdue=%t&mine=%t", org(), *overdue, *mine), nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range anyList(r["items"]) {
			m := it.(map[string]any)
			rows = append(rows, []string{s(m["id"]), s(m["status"]), s(m["source"]), s(m["due_at"]), s(m["overdue"]), s(m["title"])})
		}
		table([]string{"ID", "STATUS", "SOURCE", "DUE", "OVERDUE", "TITLE"}, rows)
	default:
		usageIncidents()
	}
}
