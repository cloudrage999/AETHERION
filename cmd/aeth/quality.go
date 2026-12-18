package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"time"
)

func usageQuality() {
	fmt.Fprintln(os.Stderr, `usage:
  aeth quality upload FILE [--format sarif|sonarqube|clang-tidy|sanitizer|valgrind|format-list|fuzz] [--tool T] [--category C] [TARGET]
  aeth quality coverage FILE [TARGET]                     Cobertura XML, LCOV or Go cover profile
  aeth quality findings [TARGET] [--severity S] [--status open|suppressed|tool_suppressed] [--new]
  aeth quality suppress REPO (--fingerprint FP | --rule RULE [--path PREFIX]) --reason TEXT [--days N]
  aeth quality suppressions [REPO] · aeth quality revoke SUPPRESSION_ID
  aeth quality gate [show | set FILE.json]
  aeth quality check [TARGET]                             exit 3 when the quality gate fails
  aeth quality contract FILE --name NAME [TARGET]         OpenAPI 3 / Swagger 2.0, compared with the previous commit's
  aeth quality contracts [REPO] [--name NAME] · aeth quality contract-show ID
TARGET: --repo URL --commit SHA | --run RUN_ID
        (defaults: $GITHUB_SERVER_URL/$GITHUB_REPOSITORY + $GITHUB_SHA, or $CI_PROJECT_URL + $CI_COMMIT_SHA)`)
	os.Exit(2)
}

// qualityFlags parses --name value flags and returns positional arguments.
func qualityFlags(args []string) (map[string]string, []string) {
	f, pos := map[string]string{}, []string{}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if len(a) > 2 && a[:2] == "--" {
			if a == "--new" {
				f["new"] = "true"
				continue
			}
			if i+1 >= len(args) {
				usageQuality()
			}
			f[a[2:]] = args[i+1]
			i++
			continue
		}
		pos = append(pos, a)
	}
	if f["run"] == "" {
		if f["repo"] == "" {
			if r := os.Getenv("GITHUB_REPOSITORY"); r != "" {
				f["repo"] = os.Getenv("GITHUB_SERVER_URL") + "/" + r
			} else {
				f["repo"] = os.Getenv("CI_PROJECT_URL")
			}
		}
		if f["commit"] == "" {
			f["commit"] = os.Getenv("GITHUB_SHA") + os.Getenv("CI_COMMIT_SHA")
		}
	}
	return f, pos
}

func qualityQuery(f map[string]string, keys ...string) string {
	q := url.Values{}
	for _, k := range append([]string{"repo", "commit"}, keys...) {
		if f[k] != "" {
			q.Set(k, f[k])
		}
	}
	if f["run"] != "" {
		q.Set("run_id", f["run"])
		q.Del("repo")
		q.Del("commit")
	}
	return q.Encode()
}

func cmdQuality(args []string) {
	if len(args) == 0 {
		usageQuality()
	}
	f, pos := qualityFlags(args[1:])
	switch args[0] {
	case "upload", "coverage":
		if len(pos) != 1 {
			usageQuality()
		}
		raw, err := os.ReadFile(pos[0])
		check(err)
		var r map[string]any
		if args[0] == "upload" {
			check(rawPost(org()+"/quality/scans?"+qualityQuery(f, "format", "tool", "category"), "application/octet-stream", raw, &r))
			sc := r["scan"].(map[string]any)
			if jsonOut {
				printJSON(sc)
				return
			}
			fmt.Printf("scan %s: %s, %v finding(s), %v new, severities %v\n", s(sc["id"]), s(sc["tool"]), sc["findings"], sc["new_findings"], sc["by_severity"])
			return
		}
		check(rawPost(org()+"/quality/coverage?"+qualityQuery(f), "application/octet-stream", raw, &r))
		c := r["coverage"].(map[string]any)
		fmt.Printf("coverage %v%% (%s)\n", c["percent"], s(c["format"]))
	case "findings":
		var r map[string]any
		check(call("GET", org()+"/quality/findings?"+qualityQuery(f, "severity", "status", "new"), nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range anyList(r["items"]) {
			m := it.(map[string]any)
			loc := s(m["file"])
			if m["line"] != nil {
				loc += ":" + s(m["line"])
			}
			n := ""
			if m["new"] == true {
				n = "new"
			}
			rows = append(rows, []string{s(m["severity"]), s(m["category"]), s(m["rule_id"]), loc, s(m["status"]), n, short(m["fingerprint"])})
		}
		table([]string{"SEVERITY", "CATEGORY", "RULE", "LOCATION", "STATUS", "NEW", "FINGERPRINT"}, rows)
	case "suppress":
		if len(pos) != 1 || f["reason"] == "" || (f["fingerprint"] == "" && f["rule"] == "") {
			usageQuality()
		}
		body := map[string]any{"repo": pos[0], "reason": f["reason"], "path_prefix": f["path"]}
		if f["fingerprint"] != "" {
			body["fingerprint"] = f["fingerprint"]
		}
		if f["rule"] != "" {
			body["rule_id"] = f["rule"]
		}
		if f["days"] != "" {
			d, err := strconv.Atoi(f["days"])
			check(err)
			body["expires_at"] = time.Now().Add(time.Duration(d) * 24 * time.Hour).UTC().Format(time.RFC3339)
		}
		var r map[string]any
		check(call("POST", org()+"/quality/suppressions", body, &r))
		sp := r["suppression"].(map[string]any)
		fmt.Printf("suppression %s until %s\n", s(sp["id"]), s(sp["expires_at"]))
	case "suppressions":
		repo := ""
		if len(pos) > 0 {
			repo = pos[0]
		}
		var r map[string]any
		check(call("GET", org()+"/quality/suppressions?repo="+url.QueryEscape(repo), nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range anyList(r["items"]) {
			m := it.(map[string]any)
			what := s(m["rule_id"])
			if m["fingerprint"] != nil {
				what = "fp " + short(m["fingerprint"])
			}
			rows = append(rows, []string{s(m["id"]), s(m["repo"]), what, s(m["reason"]), s(m["expires_at"]), map[bool]string{true: "active", false: "inactive"}[m["active"] == true]})
		}
		table([]string{"ID", "REPO", "MATCH", "REASON", "EXPIRES", "STATE"}, rows)
	case "revoke":
		if len(pos) != 1 {
			usageQuality()
		}
		check(call("DELETE", org()+"/quality/suppressions/"+pos[0], nil, nil))
		fmt.Println("revoked")
	case "contract":
		if len(pos) != 1 || f["name"] == "" {
			usageQuality()
		}
		raw, err := os.ReadFile(pos[0])
		check(err)
		var r map[string]any
		check(rawPost(org()+"/quality/contracts?"+qualityQuery(f, "name"), "application/octet-stream", raw, &r))
		c := r["contract"].(map[string]any)
		if jsonOut {
			printJSON(c)
			return
		}
		fmt.Printf("contract %s: %s %s, %v operation(s), compatible=%v, %v breaking, %v non-breaking\n", s(c["id"]), s(c["name"]), s(c["format"]), c["operations"], c["compatible"], c["breaking_count"], c["nonbreaking_count"])
		if rep, ok := c["report"].(map[string]any); ok {
			for _, ch := range anyList(rep["breaking"]) {
				m := ch.(map[string]any)
				fmt.Printf("  BREAKING %s %s: %s\n", s(m["operation"]), s(m["location"]), s(m["detail"]))
			}
		}
		if c["compatible"] != true {
			os.Exit(3)
		}
	case "contracts":
		if len(pos) == 1 {
			f["repo"] = pos[0]
		}
		var r map[string]any
		check(call("GET", org()+"/quality/contracts?"+url.Values{"repo": {f["repo"]}, "name": {f["name"]}}.Encode(), nil, &r))
		printJSON(r["items"])
	case "contract-show":
		if len(pos) != 1 {
			usageQuality()
		}
		var r map[string]any
		check(call("GET", org()+"/quality/contracts/"+url.PathEscape(pos[0]), nil, &r))
		printJSON(r["contract"])
	case "gate":
		if len(pos) == 2 && pos[0] == "set" {
			raw, err := os.ReadFile(pos[1])
			check(err)
			var body map[string]any
			check(json.Unmarshal(raw, &body))
			var r map[string]any
			check(call("PUT", org()+"/quality/gate", body, &r))
			printJSON(r["gate"])
			return
		}
		var r map[string]any
		check(call("GET", org()+"/quality/gate", nil, &r))
		printJSON(r["gate"])
	case "check":
		if f["run"] != "" {
			fmt.Fprintln(os.Stderr, "check takes --repo and --commit")
			os.Exit(2)
		}
		var r map[string]any
		check(call("GET", org()+"/quality/evaluate?"+qualityQuery(f), nil, &r))
		if jsonOut {
			printJSON(r)
		} else {
			fmt.Printf("quality gate for %s @ %s: passed=%v (configured=%v, %v scans)\n", s(r["repo"]), short(r["commit"]), r["passed"], r["configured"], r["scans"])
			for _, c := range anyList(r["checks"]) {
				m := c.(map[string]any)
				fmt.Printf("  %-15s %-5s %s\n", s(m["name"]), s(m["status"]), s(m["detail"]))
			}
		}
		if r["passed"] != true && r["configured"] == true {
			os.Exit(3)
		}
	default:
		usageQuality()
	}
}
