package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// callRaw sends a non-JSON body (CSV uploads).
func callRaw(method, path, contentType string, body []byte, out any) error {
	req, err := http.NewRequest(method, strings.TrimRight(cfg.URL, "/")+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	if cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.Token)
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("User-Agent", "aeth/"+version)
	resp, err := (&http.Client{Timeout: 5 * time.Minute}).Do(req)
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
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}

func money(v any) string {
	f, _ := v.(float64)
	return strconv.FormatFloat(f, 'f', 2, 64)
}

// cmdCosts covers reports, imports, waste and recommendations.
func cmdCosts(args []string) {
	sub := "report"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub, args = args[0], args[1:]
	}
	switch sub {
	case "report":
		fs := flag.NewFlagSet("costs report", flag.ExitOnError)
		by := fs.String("by", "project", "group by: project, team, product, service, environment, resource, connection, entity, source, attribution, month")
		from := fs.String("from", "", "start date YYYY-MM-DD (default: start of month)")
		to := fs.String("to", "", "end date YYYY-MM-DD, exclusive (default: start of next month)")
		_ = fs.Parse(args)
		q := url.Values{"group_by": {*by}}
		if *from != "" {
			q.Set("from", *from)
		}
		if *to != "" {
			q.Set("to", *to)
		}
		var r map[string]any
		check(call("GET", org()+"/costs/report?"+q.Encode(), nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range r["items"].([]any) {
			m := it.(map[string]any)
			rows = append(rows, []string{s(m["key"]), s(m["currency"]), money(m["actual"]), money(m["estimate"])})
		}
		table([]string{strings.ToUpper(*by), "CUR", "ACTUAL", "ESTIMATE"}, rows)
		for cur, tt := range r["totals"].(map[string]any) {
			t := tt.(map[string]any)
			fmt.Printf("total %s: actual %s, estimate %s (never added together)\n", cur, money(t["actual"]), money(t["estimate"]))
		}
	case "import":
		fs := flag.NewFlagSet("costs import", flag.ExitOnError)
		source := fs.String("source", "", "source name, e.g. aws-cur")
		kind := fs.String("kind", "actual", "actual or estimate")
		cur := fs.String("currency", "", "default ISO 4217 currency")
		gran := fs.String("granularity", "day", "hour, day or month")
		files := parseInterspersed(fs, args)
		if len(files) != 1 || *source == "" {
			die("usage: aeth costs import --source S [--kind actual|estimate] [--currency EUR] [--granularity day] FILE.csv|FILE.json")
		}
		b, err := os.ReadFile(files[0])
		check(err)
		var r map[string]any
		if strings.HasSuffix(strings.ToLower(files[0]), ".csv") {
			q := url.Values{"source": {*source}, "kind": {*kind}, "currency": {*cur}, "granularity": {*gran}}
			check(callRaw("POST", org()+"/costs/import?"+q.Encode(), "text/csv", b, &r))
		} else {
			var recs []any
			if err := json.Unmarshal(b, &recs); err != nil {
				die("JSON file must be an array of records: %v", err)
			}
			check(call("POST", org()+"/costs/import", map[string]any{"source": *source, "kind": *kind, "currency": *cur, "granularity": *gran, "records": recs}, &r))
		}
		if jsonOut {
			printJSON(r)
			return
		}
		fmt.Printf("import %s: %s new, %s updated, %s rejected\n", s(r["id"]), s(r["accepted"]), s(r["updated"]), s(r["rejected"]))
		for _, e := range r["errors"].([]any) {
			m := e.(map[string]any)
			fmt.Printf("  row %s %s: %s\n", s(m["row"]), s(m["key"]), s(m["error"]))
		}
		for _, a := range r["alerts"].([]any) {
			m := a.(map[string]any)
			fmt.Printf("  ALERT budget %s crossed %s%%: %s of %s %s\n", s(m["budget"]), s(m["threshold"]), money(m["spent"]), money(m["amount"]), s(m["currency"]))
		}
	case "waste":
		fs := flag.NewFlagSet("costs waste", flag.ExitOnError)
		idle := fs.Int("idle-days", 14, "days without an allocation before a resource is idle")
		_ = fs.Parse(args)
		var r map[string]any
		check(call("GET", fmt.Sprintf("%s/costs/waste?idle_days=%d", org(), *idle), nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range r["items"].([]any) {
			m := it.(map[string]any)
			rows = append(rows, []string{s(m["kind"]), s(m["label"]), money(m["monthly"]) + " " + s(m["currency"]), s(m["basis"])})
		}
		table([]string{"FINDING", "SUBJECT", "MONTHLY", "BASIS"}, rows)
	case "recs", "recommendations":
		if len(args) > 0 {
			switch args[0] {
			case "refresh":
				var r map[string]any
				check(call("POST", org()+"/cost-recommendations/refresh", nil, &r))
				fmt.Printf("%s opened, %s resolved\n", s(r["opened"]), s(r["resolved"]))
				return
			case "accept", "dismiss":
				need(args, 2, "aeth costs recs accept|dismiss ID [REASON...]")
				d := map[string]string{"accept": "accepted", "dismiss": "dismissed"}[args[0]]
				check(call("POST", org()+"/cost-recommendations/"+args[1]+"/decide", map[string]any{"decision": d, "note": strings.Join(args[2:], " ")}, nil))
				fmt.Println("recommendation " + d)
				return
			}
		}
		var r map[string]any
		check(call("GET", org()+"/cost-recommendations", nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range r["items"].([]any) {
			m := it.(map[string]any)
			rows = append(rows, []string{s(m["id"]), s(m["title"]), money(m["impact_monthly"]) + " " + s(m["currency"]), s(m["risk"]), s(m["status"])})
		}
		table([]string{"ID", "RECOMMENDATION", "IMPACT/MO", "RISK", "STATUS"}, rows)
	default:
		die("usage: aeth costs [report|import|waste|recs] ...")
	}
}

// cmdBudgets lists and manages budgets.
func cmdBudgets(args []string) {
	if len(args) > 0 && args[0] == "create" {
		fs := flag.NewFlagSet("budgets create", flag.ExitOnError)
		scope := fs.String("scope", "org", "org | project:<slug> | team:<name> | environment:<id> | connection:<id>")
		amount := fs.Float64("amount", 0, "amount per period")
		cur := fs.String("currency", "", "ISO 4217 currency")
		period := fs.String("period", "monthly", "monthly, quarterly or yearly")
		parent := fs.String("parent", "", "allocate from this parent budget id")
		enforce := fs.Bool("enforce", false, "refuse provisioning that would exceed it")
		names := parseInterspersed(fs, args[1:])
		if len(names) < 1 {
			die("usage: aeth budgets create NAME --amount N --currency EUR [--scope project:payments] [--parent ID] [--enforce]")
		}
		kind, id, _ := strings.Cut(*scope, ":")
		var r map[string]any
		check(call("POST", org()+"/budgets", map[string]any{"name": strings.Join(names, " "), "scope_kind": kind, "scope_id": id, "amount": *amount,
			"currency": *cur, "period": *period, "parent_id": *parent, "enforce": *enforce}, &r))
		fmt.Printf("budget %s created: %s of %s %s spent (%s)\n", s(r["id"]), money(r["spent"]), money(r["amount"]), s(r["currency"]), s(r["status"]))
		return
	}
	if len(args) > 1 && args[0] == "archive" {
		check(call("DELETE", org()+"/budgets/"+args[1], nil, nil))
		fmt.Println("budget archived")
		return
	}
	var r map[string]any
	check(call("GET", org()+"/budgets", nil, &r))
	if jsonOut {
		printJSON(r)
		return
	}
	var rows [][]string
	for _, it := range r["items"].([]any) {
		m := it.(map[string]any)
		name := s(m["name"])
		if m["parent_id"] != nil {
			name = "  └ " + name
		}
		enf := ""
		if m["enforce"] == true {
			enf = "enforced"
		}
		rows = append(rows, []string{s(m["id"]), name, s(m["scope_kind"]) + ":" + s(m["scope_label"]), money(m["spent"]) + "/" + money(m["amount"]) + " " + s(m["currency"]),
			money(m["forecast"]), s(m["status"]), enf})
	}
	table([]string{"ID", "BUDGET", "SCOPE", "SPENT", "FORECAST", "STATUS", ""}, rows)
}

// cmdRates shows or sets the rate card.
func cmdRates(args []string) {
	if len(args) >= 5 && args[0] == "set" {
		m, err := strconv.ParseFloat(args[3], 64)
		check(err)
		check(call("PUT", org()+"/cost-rates", map[string]any{"provider": args[1], "operation": args[2], "monthly": m, "currency": args[4]}, nil))
		fmt.Println("rate saved")
		return
	}
	var r map[string]any
	check(call("GET", org()+"/cost-rates", nil, &r))
	if jsonOut {
		printJSON(r)
		return
	}
	var rows [][]string
	for _, it := range r["items"].([]any) {
		m := it.(map[string]any)
		rows = append(rows, []string{s(m["provider"]), s(m["operation"]), money(m["monthly"]) + " " + s(m["currency"]), s(m["source"])})
	}
	table([]string{"PROVIDER", "OPERATION", "MONTHLY", "SOURCE"}, rows)
}

// parseInterspersed parses flags that may follow positional arguments and returns the
// positionals.
func parseInterspersed(fs *flag.FlagSet, args []string) []string {
	var pos []string
	for {
		_ = fs.Parse(args)
		args = fs.Args()
		if len(args) == 0 {
			return pos
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}
