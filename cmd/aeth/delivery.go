package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

func usageDelivery() {
	fmt.Fprintln(os.Stderr, `usage:
  aeth pipelines list
  aeth pipelines create NAME PROVIDER [SERVICE_ID]          provider: github_actions|gitlab_ci|jenkins|tekton|woodpecker|generic
  aeth pipelines runs PIPELINE_ID
  aeth pipelines history PIPELINE_ID
  aeth pipelines report-tests PIPELINE_ID RUN_EXTERNAL_ID FILE [TOOL]   upload a JUnit XML report
  aeth pipelines link-artifact PIPELINE_ID RUN_EXTERNAL_ID ARTIFACT_ID
  aeth pipelines template PROVIDER LANGUAGE [IMAGE]          print a CI configuration
  aeth releases list [SERVICE_ID]
  aeth releases create SERVICE_ID VERSION [--run RUN_ID] [--artifact ID ...]
  aeth releases approve RELEASE_ID
  aeth deploy RELEASE_ID STAGE [rolling|blue_green|canary]   gated deployment
  aeth deployments advance DEPLOYMENT_ID succeeded|failed [NOTE]
  aeth deployments rollback DEPLOYMENT_ID REASON
  aeth lineage --commit SHA | --artifact ID_OR_DIGEST`)
	os.Exit(2)
}

func rawPost(path, contentType string, body []byte, out any) error {
	req, err := http.NewRequest("POST", strings.TrimRight(cfg.URL, "/")+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	if cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.Token)
	}
	req.Header.Set("Content-Type", contentType)
	resp, err := (&http.Client{Timeout: 2 * time.Minute}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return fmt.Errorf("%s: %s", resp.Status, bytes.TrimSpace(b))
	}
	return json.Unmarshal(b, out)
}

// runByExternal returns the run id for an external CI run id, creating the run if needed.
// Recording "running" never regresses a run that already finished.
func runByExternal(pipelineID, external string) string {
	var r map[string]any
	check(call("POST", org()+"/pipelines/"+pipelineID+"/runs", map[string]any{"external_id": external, "status": "running", "commit_sha": os.Getenv("GITHUB_SHA") + os.Getenv("CI_COMMIT_SHA")}, &r))
	return s(r["run"].(map[string]any)["id"])
}

func printDeployment(d map[string]any) {
	if jsonOut {
		printJSON(d)
		return
	}
	fmt.Printf("deployment %s: %s %s → %s (%s)\n", s(d["id"]), s(d["version"]), s(d["strategy"]), s(d["stage"]), s(d["status"]))
	for _, g := range anyList(d["gates"]) {
		m := g.(map[string]any)
		fmt.Printf("  gate %-16s %-7s %s\n", s(m["name"]), s(m["status"]), s(m["detail"]))
	}
	for i, st := range anyList(d["steps"]) {
		m := st.(map[string]any)
		fmt.Printf("  step %d %-30s %s\n", i+1, s(m["name"]), s(m["status"]))
	}
}

func cmdPipelines(args []string) {
	if len(args) == 0 {
		usageDelivery()
	}
	need := func(n int) {
		if len(args) < n {
			usageDelivery()
		}
	}
	var r map[string]any
	switch args[0] {
	case "list":
		check(call("GET", org()+"/pipelines", nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range anyList(r["items"]) {
			m := it.(map[string]any)
			last := "-"
			if lr, ok := m["last_run"].(map[string]any); ok {
				last = s(lr["status"])
			}
			rows = append(rows, []string{s(m["id"]), s(m["name"]), s(m["provider"]), last, s(m["success_rate"])})
		}
		table([]string{"ID", "NAME", "PROVIDER", "LAST RUN", "SUCCESS RATE"}, rows)
	case "create":
		need(3)
		body := map[string]any{"name": args[1], "provider": args[2]}
		if len(args) > 3 {
			body["service_id"] = args[3]
		}
		check(call("POST", org()+"/pipelines", body, &r))
		p := r["pipeline"].(map[string]any)
		fmt.Printf("pipeline %s (%s)\n", s(p["name"]), s(p["id"]))
	case "runs":
		need(2)
		check(call("GET", org()+"/pipelines/"+args[1]+"/runs", nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range anyList(r["items"]) {
			m := it.(map[string]any)
			tests := "-"
			if t, ok := m["tests"].(map[string]any); ok {
				tests = fmt.Sprintf("%s/%s failed", s(t["failures"]), s(t["tests"]))
			}
			rows = append(rows, []string{s(m["external_id"]), s(m["status"]), short(m["commit_sha"]), s(m["duration_s"]), tests})
		}
		table([]string{"RUN", "STATUS", "COMMIT", "SECONDS", "TESTS"}, rows)
	case "history":
		need(2)
		check(call("GET", org()+"/pipelines/"+args[1]+"/history", nil, &r))
		printJSON(r)
	case "report-tests":
		need(4)
		raw, err := os.ReadFile(args[3])
		check(err)
		q := ""
		if len(args) > 4 {
			q = "?tool=" + args[4]
		}
		check(rawPost(org()+"/pipeline-runs/"+runByExternal(args[1], args[2])+"/test-reports"+q, "application/xml", raw, &r))
		rep := r["report"].(map[string]any)
		fmt.Printf("%s: %s tests, %s failures, %s errors, %s skipped\n", s(rep["tool"]), s(rep["tests"]), s(rep["failures"]), s(rep["errors"]), s(rep["skipped"]))
	case "link-artifact":
		need(4)
		check(call("POST", org()+"/pipeline-runs/"+runByExternal(args[1], args[2])+"/artifacts", map[string]any{"artifact_id": args[3]}, &r))
		fmt.Println("linked")
	case "template":
		need(3)
		body := map[string]any{"provider": args[1], "language": args[2], "security": true}
		if len(args) > 3 {
			body["image"] = args[3]
		}
		check(call("POST", org()+"/pipeline-templates", body, &r))
		fmt.Fprintf(os.Stderr, "# save as %s\n", s(r["path"]))
		fmt.Print(s(r["content"]))
	default:
		usageDelivery()
	}
}


func cmdReleases(args []string) {
	if len(args) == 0 {
		usageDelivery()
	}
	var r map[string]any
	switch args[0] {
	case "list":
		q := ""
		if len(args) > 1 {
			q = "?service_id=" + args[1]
		}
		check(call("GET", org()+"/releases"+q, nil, &r))
		if jsonOut {
			printJSON(r)
			return
		}
		var rows [][]string
		for _, it := range anyList(r["items"]) {
			m := it.(map[string]any)
			var where []string
			for _, d := range anyList(m["deployed"]) {
				dm := d.(map[string]any)
				where = append(where, s(dm["stage"])+":"+s(dm["status"]))
			}
			rows = append(rows, []string{s(m["id"]), s(m["version"]), s(m["status"]), strings.Join(where, " ")})
		}
		table([]string{"ID", "VERSION", "STATUS", "DEPLOYED"}, rows)
	case "create":
		if len(args) < 3 {
			usageDelivery()
		}
		body := map[string]any{"service_id": args[1], "version": args[2]}
		var arts []string
		for i := 3; i+1 < len(args); i += 2 {
			switch args[i] {
			case "--run":
				body["run_id"] = args[i+1]
			case "--artifact":
				arts = append(arts, args[i+1])
			}
		}
		if len(arts) > 0 {
			body["artifact_ids"] = arts
		}
		check(call("POST", org()+"/releases", body, &r))
		rel := r["release"].(map[string]any)
		fmt.Printf("release %s %s (%s), awaiting approval\n", s(rel["version"]), s(rel["id"]), s(rel["status"]))
	case "approve":
		if len(args) < 2 {
			usageDelivery()
		}
		check(call("POST", org()+"/releases/"+args[1]+"/approve", nil, &r))
		fmt.Println("approved")
	default:
		usageDelivery()
	}
}

func cmdDeploy(args []string) {
	if len(args) < 2 {
		usageDelivery()
	}
	body := map[string]any{"release_id": args[0], "stage": args[1]}
	if len(args) > 2 {
		body["strategy"] = args[2]
	}
	var r map[string]any
	check(call("POST", org()+"/deployments", body, &r))
	d := r["deployment"].(map[string]any)
	printDeployment(d)
	if d["status"] == "blocked" {
		os.Exit(1)
	}
}

func cmdDeployments(args []string) {
	if len(args) < 3 {
		usageDelivery()
	}
	var r map[string]any
	switch args[0] {
	case "advance":
		note := ""
		if len(args) > 3 {
			note = strings.Join(args[3:], " ")
		}
		check(call("POST", org()+"/deployments/"+args[1]+"/advance", map[string]any{"outcome": args[2], "note": note}, &r))
	case "rollback":
		check(call("POST", org()+"/deployments/"+args[1]+"/rollback", map[string]any{"reason": strings.Join(args[2:], " ")}, &r))
	default:
		usageDelivery()
	}
	printDeployment(r["deployment"].(map[string]any))
}

func cmdLineage(args []string) {
	if len(args) < 2 {
		usageDelivery()
	}
	q := map[string]string{"--commit": "commit", "--artifact": "artifact"}[args[0]]
	if q == "" {
		usageDelivery()
	}
	var r map[string]any
	check(call("GET", org()+"/lineage?"+q+"="+args[1], nil, &r))
	if jsonOut {
		printJSON(r)
		return
	}
	fmt.Printf("commits:     %v\n", r["commits"])
	for _, x := range anyList(r["runs"]) {
		m := x.(map[string]any)
		fmt.Printf("run          %s %s\n", s(m["external_id"]), s(m["status"]))
	}
	for _, x := range anyList(r["artifacts"]) {
		m := x.(map[string]any)
		fmt.Printf("artifact     %s %s\n", s(m["name"]), s(m["digest"]))
	}
	for _, x := range anyList(r["releases"]) {
		m := x.(map[string]any)
		fmt.Printf("release      %s %s\n", s(m["version"]), s(m["status"]))
	}
	for _, x := range anyList(r["deployments"]) {
		m := x.(map[string]any)
		fmt.Printf("deployment   %s → %s %s\n", s(m["version"]), s(m["stage"]), s(m["status"]))
	}
	for _, x := range anyList(r["runtime"]) {
		m := x.(map[string]any)
		fmt.Printf("runtime      %s %s\n", s(m["type"]), s(m["name"]))
	}
	for _, g := range anyList(r["gaps"]) {
		fmt.Printf("gap          %s\n", s(g))
	}
}
