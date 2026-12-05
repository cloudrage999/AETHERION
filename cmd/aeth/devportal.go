package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"strings"
)

func usageDevPortal() {
	fmt.Fprintln(os.Stderr, `usage:
  aeth api list · aeth api add NAME [--title T] [--service SERVICE_ID]
  aeth api import NAME openapi.yaml [--fail-on-breaking]     exit 3 when breaking changes are rejected
  aeth api show NAME [--version V] · aeth api versions NAME
  aeth api contract NAME interactions.json [--version V] [--commit SHA]   exit 3 when any interaction fails
  aeth commits push [--repo URL] [--range A..B]   send commits from the local git log (default: last 50)
  aeth trace ISSUE [--repo URL]
  aeth repos · aeth deps [QUERY] [--drift] · aeth me · aeth arch
  aeth export [FILE]                               organization export (admins)
  aeth maturity · aeth scorecards`)
	os.Exit(2)
}

func cmdAPI(args []string) {
	if len(args) == 0 {
		usageDevPortal()
	}
	f, pos := ffFlags(args[1:])
	for _, a := range args[1:] {
		if a == "--fail-on-breaking" {
			f["fail-on-breaking"] = "true"
		}
	}
	var r map[string]any
	switch args[0] {
	case "list":
		check(call("GET", org()+"/apis", nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range anyList(r["items"]) {
			m := it.(map[string]any)
			rows = append(rows, []string{s(m["name"]), s(m["service"]), s(m["latest_version"]), s(m["operations"]), s(m["last_contract"])})
		}
		table([]string{"API", "SERVICE", "VERSION", "OPERATIONS", "CONTRACT"}, rows)
	case "add":
		if len(pos) != 1 {
			usageDevPortal()
		}
		b := map[string]any{"name": pos[0], "title": f["title"]}
		if f["service"] != "" {
			b["service_id"] = f["service"]
		}
		check(call("POST", org()+"/apis", b, &r))
		fmt.Println("registered", pos[0])
	case "import":
		if len(pos) != 2 {
			usageDevPortal()
		}
		raw, err := os.ReadFile(pos[1])
		check(err)
		q := ""
		if f["fail-on-breaking"] == "true" {
			q = "?fail_on_breaking=true"
		}
		if err := rawPost(org()+"/apis/"+pos[0]+"/versions"+q, "application/yaml", raw, &r); err != nil {
			if strings.Contains(err.Error(), "breaking change") {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(3)
			}
			check(err)
		}
		v := r["version"].(map[string]any)
		fmt.Printf("version %s: %v operations, %v breaking change(s)\n", s(v["version"]), v["operations"], v["breaking_changes"])
		for _, c := range anyList(v["changes"]) {
			cm := c.(map[string]any)
			mark := " "
			if cm["breaking"] == true {
				mark = "!"
			}
			fmt.Printf("  %s %s: %s\n", mark, s(cm["operation"]), s(cm["detail"]))
		}
	case "show":
		if len(pos) != 1 {
			usageDevPortal()
		}
		q := ""
		if f["version"] != "" {
			q = "?version=" + url.QueryEscape(f["version"])
		}
		check(call("GET", org()+"/apis/"+pos[0]+q, nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		fmt.Printf("%s %s (OpenAPI %s)\n", s(r["title"]), s(r["version"]), s(r["openapi"]))
		for _, o := range anyList(r["operations"]) {
			m := o.(map[string]any)
			fmt.Printf("  %-7s %s  %s\n", s(m["method"]), s(m["path"]), s(m["summary"]))
		}
	case "versions":
		if len(pos) != 1 {
			usageDevPortal()
		}
		check(call("GET", org()+"/apis/"+pos[0]+"/versions", nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range anyList(r["items"]) {
			m := it.(map[string]any)
			rows = append(rows, []string{s(m["version"]), s(m["operations"]), s(m["breaking_changes"]), s(m["created_at"])})
		}
		table([]string{"VERSION", "OPERATIONS", "BREAKING", "IMPORTED"}, rows)
	case "contract":
		if len(pos) != 2 {
			usageDevPortal()
		}
		raw, err := os.ReadFile(pos[1])
		check(err)
		var inter []map[string]any
		check(json.Unmarshal(raw, &inter))
		check(call("POST", org()+"/apis/"+pos[0]+"/contract-checks", map[string]any{"version": f["version"], "commit_sha": f["commit"], "interactions": inter}, &r))
		run := r["run"].(map[string]any)
		if jsonOut {
			printJSON(run)
		} else {
			fmt.Printf("contract %s: %v passed, %v failed\n", s(run["version"]), run["passed"], run["failed"])
			for _, x := range anyList(run["results"]) {
				m := x.(map[string]any)
				if m["passed"] != true {
					fmt.Printf("  ✗ %s: %s\n", s(m["name"]), strings.Join(strs(m["problems"]), "; "))
				}
			}
		}
		if run["failed"].(float64) > 0 {
			os.Exit(3)
		}
	default:
		usageDevPortal()
	}
}

func cmdCommits(args []string) {
	if len(args) == 0 || args[0] != "push" {
		usageDevPortal()
	}
	f, _ := ffFlags(args[1:])
	repo := f["repo"]
	if repo == "" {
		out, err := exec.Command("git", "config", "--get", "remote.origin.url").Output()
		check(err)
		repo = strings.TrimSuffix(strings.TrimSpace(string(out)), ".git")
	}
	rng := []string{"-n", "50"}
	if f["range"] != "" {
		rng = []string{f["range"]}
	}
	out, err := exec.Command("git", append([]string{"log", "--format=%H%x1f%an%x1f%aI%x1f%B%x1e"}, rng...)...).Output()
	check(err)
	var commits []map[string]any
	for _, rec := range strings.Split(string(out), "\x1e") {
		parts := strings.SplitN(strings.TrimSpace(rec), "\x1f", 4)
		if len(parts) != 4 {
			continue
		}
		commits = append(commits, map[string]any{"repo": repo, "sha": parts[0], "author": parts[1], "committed_at": parts[2], "message": parts[3]})
	}
	if len(commits) == 0 {
		fmt.Println("no commits")
		return
	}
	var r map[string]any
	check(call("POST", org()+"/commits", map[string]any{"commits": commits}, &r))
	fmt.Printf("sent %d commit(s), %v new\n", len(commits), r["recorded"])
}

func cmdTrace(args []string) {
	f, pos := ffFlags(args)
	if len(pos) != 1 {
		usageDevPortal()
	}
	q := url.Values{"issue": {pos[0]}}
	if f["repo"] != "" {
		q.Set("repo", f["repo"])
	}
	var r map[string]any
	check(call("GET", org()+"/trace?"+q.Encode(), nil, &r))
	if jsonOut {
		printJSON(r)
		return
	}
	fmt.Printf("%s: %s\n", s(r["issue"]), s(r["summary"]))
	for _, k := range []string{"commits", "runs", "releases", "deployments"} {
		for _, it := range anyList(r[k]) {
			m := it.(map[string]any)
			id := s(m["title"])
			if k == "commits" {
				id = short(m["id"]) + " " + id
			}
			fmt.Printf("  %-11s %s %s\n", strings.TrimSuffix(k, "s"), id, s(m["status"]))
		}
	}
}

func cmdRepos(args []string) {
	var r map[string]any
	check(call("GET", org()+"/repos", nil, &r))
	if jsonOut {
		printJSON(r)
		return
	}
	var rows [][]string
	for _, it := range anyList(r["items"]) {
		m := it.(map[string]any)
		rows = append(rows, []string{s(m["url"]), strings.Join(strs(m["services"]), ","), s(m["last_run_status"]), s(m["open_high_findings"]), s(m["coverage_pct"]), s(m["commits"])})
	}
	table([]string{"REPOSITORY", "SERVICES", "LAST RUN", "HIGH", "COVERAGE", "COMMITS"}, rows)
}

func cmdDeps(args []string) {
	f, pos := ffFlags(args)
	q := url.Values{}
	if len(pos) > 0 {
		q.Set("q", pos[0])
	}
	for _, a := range args {
		if a == "--drift" {
			q.Set("drift", "true")
		}
	}
	_ = f
	var r map[string]any
	check(call("GET", org()+"/dependencies?"+q.Encode(), nil, &r))
	if jsonOut {
		printJSON(r)
		return
	}
	var rows [][]string
	for _, it := range anyList(r["items"]) {
		m := it.(map[string]any)
		var vs []string
		for _, v := range anyList(m["versions"]) {
			vm := v.(map[string]any)
			vs = append(vs, s(vm["version"])+" ("+strings.Join(strs(vm["services"]), ",")+")")
		}
		rows = append(rows, []string{s(m["name"]), s(m["ecosystem"]), strings.Join(vs, " "), strings.Join(strs(m["licenses"]), ",")})
	}
	table([]string{"PACKAGE", "ECOSYSTEM", "VERSIONS (SERVICES)", "LICENSES"}, rows)
}

func cmdMe(args []string) {
	var r map[string]any
	check(call("GET", org()+"/me/dashboard", nil, &r))
	if jsonOut {
		printJSON(r)
		return
	}
	section := func(title, key string, f func(m map[string]any) string) {
		items := anyList(r[key])
		fmt.Printf("%s (%d)\n", title, len(items))
		for _, it := range items {
			fmt.Println("  " + f(it.(map[string]any)))
		}
	}
	section("My services", "my_services", func(m map[string]any) string {
		return fmt.Sprintf("%s (tier %v) open incidents: %v", s(m["name"]), m["tier"], m["open_incidents"])
	})
	section("Failing pipelines", "failing_pipelines", func(m map[string]any) string { return s(m["name"]) + " " + s(m["url"]) })
	section("My open changes", "my_changes", func(m map[string]any) string { return s(m["title"]) + " [" + s(m["status"]) + "]" })
	section("Recent deployments", "recent_deployments", func(m map[string]any) string {
		return fmt.Sprintf("%s %s → %s [%s]", s(m["service"]), s(m["version"]), s(m["stage"]), s(m["status"]))
	})
}

func cmdArch(args []string) {
	var r map[string]any
	check(call("GET", org()+"/architecture", nil, &r))
	if jsonOut {
		printJSON(r)
		return
	}
	label := map[string]string{}
	for _, n := range anyList(r["nodes"]) {
		m := n.(map[string]any)
		label[s(m["id"])] = s(m["kind"]) + " " + s(m["label"])
	}
	for _, e := range anyList(r["edges"]) {
		m := e.(map[string]any)
		fmt.Printf("%s --%s--> %s\n", label[s(m["from"])], s(m["kind"]), label[s(m["to"])])
	}
}

func cmdExport(args []string) {
	var r json.RawMessage
	check(call("GET", org()+"/export", nil, &r))
	if len(args) == 0 {
		os.Stdout.Write(r)
		return
	}
	check(os.WriteFile(args[0], r, 0o600))
	fmt.Println("wrote", args[0])
}

func cmdMaturity(args []string) {
	var r map[string]any
	check(call("GET", "/api/v1/catalog/maturity", nil, &r))
	if jsonOut {
		printJSON(r)
		return
	}
	var rows [][]string
	for _, d := range anyList(r["domains"]) {
		m := d.(map[string]any)
		rows = append(rows, []string{s(m["code"]), s(m["name"]), s(m["score"]), s(m["level"]), s(m["evidence_pct"])})
	}
	t := r["total"].(map[string]any)
	rows = append(rows, []string{"ALL", "whole catalog", s(t["score"]), s(t["level"]), s(t["evidence_pct"])})
	table([]string{"DOMAIN", "NAME", "SCORE", "LEVEL", "EVIDENCE %"}, rows)
}

func cmdScorecards(args []string) {
	var r map[string]any
	check(call("GET", "/api/v1/providers/scorecards", nil, &r))
	if jsonOut {
		printJSON(r)
		return
	}
	for _, it := range anyList(r["items"]) {
		m := it.(map[string]any)
		fmt.Printf("%s: %v/100\n", s(m["provider"]), m["score"])
		for _, c := range anyList(m["checks"]) {
			cm := c.(map[string]any)
			mark := "✓"
			if cm["passed"] != true {
				mark = "✗"
			}
			fmt.Printf("  %s %-18s %s\n", mark, s(cm["name"]), s(cm["detail"]))
		}
	}
}
