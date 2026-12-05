package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"
)

func usageForecast() {
	fmt.Fprintln(os.Stderr, `usage:
  aeth metrics sources · aeth metrics source add NAME URL [--token-ref REF]
  aeth metrics pull SOURCE_ID
  aeth metrics series · aeth metrics add NAME [--unit U] [--source SOURCE_ID --query PROMQL [--step SECONDS]]
  aeth metrics push SERIES_ID FILE.json          [{"t":"2026-12-01T00:00:00Z","v":12.5}, ...]
  aeth metrics regression SERIES_ID [--baseline-hours N] [--recent-hours N]
  aeth capacity [list] · aeth capacity add NAME SERIES_ID LIMIT [--threshold PCT] · aeth capacity show ID
  aeth capacity rightsizing
  aeth forecast cost [--months N] [--project ID]
  aeth forecast risk SERVICE_ID [--stage STAGE]
  aeth forecast calibration · aeth forecast evaluate`)
	os.Exit(2)
}

func ffFlags(args []string) (map[string]string, []string) {
	f, pos := map[string]string{}, []string{}
	for i := 0; i < len(args); i++ {
		if strings.HasPrefix(args[i], "--") && i+1 < len(args) {
			f[args[i][2:]] = args[i+1]
			i++
			continue
		}
		pos = append(pos, args[i])
	}
	return f, pos
}

func numArg(v string) float64 {
	var x float64
	if _, err := fmt.Sscan(v, &x); err != nil {
		check(fmt.Errorf("not a number: %q", v))
	}
	return x
}

func cmdMetrics(args []string) {
	if len(args) == 0 {
		usageForecast()
	}
	f, pos := ffFlags(args[1:])
	var r map[string]any
	switch args[0] {
	case "sources":
		check(call("GET", org()+"/metrics/sources", nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range anyList(r["items"]) {
			m := it.(map[string]any)
			rows = append(rows, []string{short(m["id"]), s(m["name"]), s(m["kind"]), s(m["url"]), s(m["last_pull_at"]), s(m["last_error"])})
		}
		table([]string{"ID", "NAME", "KIND", "URL", "LAST PULL", "ERROR"}, rows)
	case "source":
		if len(pos) != 3 || pos[0] != "add" {
			usageForecast()
		}
		check(call("POST", org()+"/metrics/sources", map[string]any{"name": pos[1], "kind": "prometheus", "url": pos[2], "token_ref": f["token-ref"]}, &r))
		printJSON(r["source"])
	case "pull":
		if len(pos) != 1 {
			usageForecast()
		}
		check(call("POST", org()+"/metrics/sources/"+pos[0]+"/pull", nil, &r))
		printJSON(r)
	case "series":
		check(call("GET", org()+"/metrics/series", nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range anyList(r["items"]) {
			m := it.(map[string]any)
			rows = append(rows, []string{short(m["id"]), s(m["name"]), s(m["unit"]), s(m["samples"]), s(m["last_value"])})
		}
		table([]string{"ID", "NAME", "UNIT", "SAMPLES", "LAST"}, rows)
	case "add":
		if len(pos) != 1 {
			usageForecast()
		}
		body := map[string]any{"name": pos[0], "unit": f["unit"]}
		if f["source"] != "" {
			body["source_id"], body["query"] = f["source"], f["query"]
			if f["step"] != "" {
				body["step_seconds"] = int(numArg(f["step"]))
			}
		}
		check(call("POST", org()+"/metrics/series", body, &r))
		printJSON(r["series"])
	case "push":
		if len(pos) != 2 {
			usageForecast()
		}
		raw, err := os.ReadFile(pos[1])
		check(err)
		var samples []map[string]any
		check(json.Unmarshal(raw, &samples))
		check(call("POST", org()+"/metrics/series/"+pos[0]+"/samples", map[string]any{"samples": samples}, &r))
		fmt.Printf("stored %v sample(s)\n", r["stored"])
	case "regression":
		if len(pos) != 1 {
			usageForecast()
		}
		q := url.Values{}
		if f["baseline-hours"] != "" {
			q.Set("baseline_hours", f["baseline-hours"])
		}
		if f["recent-hours"] != "" {
			q.Set("recent_hours", f["recent-hours"])
		}
		check(call("GET", org()+"/metrics/series/"+pos[0]+"/regression?"+q.Encode(), nil, &r))
		printJSON(r)
	default:
		usageForecast()
	}
}

func cmdCapacity(args []string) {
	if len(args) == 0 {
		args = []string{"list"}
	}
	f, pos := ffFlags(args[1:])
	var r map[string]any
	switch args[0] {
	case "list":
		check(call("GET", org()+"/capacity", nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range anyList(r["items"]) {
			m := it.(map[string]any)
			a, _ := m["assessment"].(map[string]any)
			rows = append(rows, []string{short(m["id"]), s(m["name"]), s(a["status"]), s(a["utilization_pct"]), s(a["threshold_earliest"]), s(a["threshold_at"]), s(a["threshold_latest"]), s(a["model"])})
		}
		table([]string{"ID", "NAME", "STATUS", "USED %", "EARLIEST", "EXPECTED", "LATEST", "MODEL"}, rows)
	case "add":
		if len(pos) != 3 {
			usageForecast()
		}
		body := map[string]any{"name": pos[0], "series_id": pos[1], "limit": numArg(pos[2])}
		if f["threshold"] != "" {
			body["threshold_pct"] = numArg(f["threshold"])
		}
		check(call("POST", org()+"/capacity", body, &r))
		printJSON(r["item"])
	case "show":
		if len(pos) != 1 {
			usageForecast()
		}
		check(call("GET", org()+"/capacity/"+pos[0], nil, &r))
		printJSON(r["item"])
	case "rightsizing":
		check(call("GET", org()+"/capacity/rightsizing", nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range anyList(r["items"]) {
			m := it.(map[string]any)
			rows = append(rows, []string{s(m["name"]), s(m["limit"]), s(m["p95_utilization_pct"]), s(m["suggested_limit"]), s(m["estimated_monthly_saving"]), s(m["confidence"])})
		}
		table([]string{"NAME", "LIMIT", "P95 %", "SUGGESTED", "SAVING/MO", "CONFIDENCE"}, rows)
	default:
		usageForecast()
	}
}

func cmdForecast(args []string) {
	if len(args) == 0 {
		usageForecast()
	}
	f, pos := ffFlags(args[1:])
	var r map[string]any
	switch args[0] {
	case "cost":
		q := url.Values{}
		if f["months"] != "" {
			q.Set("months", f["months"])
		}
		if f["project"] != "" {
			q.Set("project_id", f["project"])
		}
		check(call("GET", org()+"/forecasts/cost?"+q.Encode(), nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range anyList(r["items"]) {
			c := it.(map[string]any)
			for _, mo := range anyList(c["months"]) {
				m := mo.(map[string]any)
				rows = append(rows, []string{s(c["currency"]), s(m["month"]), fmt.Sprintf("%.2f", m["low"]), fmt.Sprintf("%.2f", m["expected"]), fmt.Sprintf("%.2f", m["high"]), s(c["model"])})
			}
		}
		table([]string{"CURRENCY", "MONTH", "LOW", "EXPECTED", "HIGH", "MODEL"}, rows)
	case "risk":
		if len(pos) != 1 {
			usageForecast()
		}
		q := url.Values{"service_id": {pos[0]}}
		if f["stage"] != "" {
			q.Set("stage", f["stage"])
		}
		check(call("GET", org()+"/forecasts/deployment-risk?"+q.Encode(), nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		sv, _ := r["service"].(map[string]any)
		fmt.Printf("risk %s (confidence %s): %v of %v failed, 90%% range %v-%v; %s\n", s(r["level"]), s(r["confidence"]), sv["failures"], sv["total"], sv["low"], sv["high"], s(r["comparison"]))
		for _, l := range anyList(r["limitations"]) {
			fmt.Println("  limitation:", s(l))
		}
	case "calibration":
		check(call("GET", org()+"/forecasts/calibration", nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range anyList(r["items"]) {
			m := it.(map[string]any)
			rows = append(rows, []string{s(m["kind"]), s(m["model_version"]), s(m["evaluated"]), s(m["pending"]), s(m["range_coverage_pct"]), s(m["mape"]), s(m["verdict"])})
		}
		table([]string{"KIND", "MODEL", "EVALUATED", "PENDING", "IN RANGE %", "MAPE", "VERDICT"}, rows)
	case "evaluate":
		check(call("POST", org()+"/forecasts/evaluate", nil, &r))
		fmt.Printf("evaluated %v forecast(s)\n", r["evaluated"])
	default:
		usageForecast()
	}
}
