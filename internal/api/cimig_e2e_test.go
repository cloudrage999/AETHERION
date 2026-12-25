package api_test

import (
	"bytes"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

const freestyleJob = `<?xml version='1.1' encoding='UTF-8'?>
<project>
  <description>greets</description>
  <properties>
    <hudson.model.ParametersDefinitionProperty><parameterDefinitions>
      <hudson.model.StringParameterDefinition><name>GREETING</name><defaultValue>hello</defaultValue></hudson.model.StringParameterDefinition>
    </parameterDefinitions></hudson.model.ParametersDefinitionProperty>
  </properties>
  <scm class="hudson.scm.NullSCM"/>
  <canRoam>true</canRoam>
  <disabled>false</disabled>
  <triggers><hudson.triggers.TimerTrigger><spec>H 3 * * *</spec></hudson.triggers.TimerTrigger></triggers>
  <builders>
    <hudson.tasks.Shell><command>echo "$GREETING from the migrated job"; test "$GREETING" = "hello"</command></hudson.tasks.Shell>
  </builders>
</project>`

// TestCIMigration migrates a Jenkins freestyle job to Woodpecker CI (CAP-MIG-027): the job is
// exported and translated (with what is not migrated listed), the workflow is committed to a
// Gitea repository, the repository is activated, the migrated pipeline runs once and must
// succeed, and the Jenkins job is disabled, each as an ordinary change.
func TestCIMigration(t *testing.T) {
	jk, wp, gt := os.Getenv("AETHER_TEST_JENKINS"), os.Getenv("AETHER_TEST_WOODPECKER"), os.Getenv("AETHER_TEST_GITEA_A")
	if jk == "" || wp == "" || gt == "" {
		t.Skip("needs AETHER_TEST_JENKINS, AETHER_TEST_WOODPECKER and AETHER_TEST_GITEA_A (scripts/test-targets.sh delivery, git, woodpecker)")
	}
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	gtok := os.Getenv("AETHER_TEST_GITEA_A_TOKEN")
	suffix := fmt.Sprint(time.Now().UnixNano() % 1e7)
	job, repo := "greet-"+suffix, "cim"+suffix

	// The Jenkins job and an empty-ish repository on the forge.
	req, _ := http.NewRequest("POST", jk+"/createItem?name="+job, bytes.NewReader([]byte(freestyleJob)))
	req.SetBasicAuth(os.Getenv("AETHER_TEST_JENKINS_USER"), os.Getenv("AETHER_TEST_JENKINS_TOKEN"))
	req.Header.Set("Content-Type", "application/xml")
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != 200 {
		t.Fatalf("create job: %v %v", err, resp)
	}
	giteaAPI(t, gt, gtok, "POST", "/user/repos", map[string]any{"name": repo, "auto_init": true, "default_branch": "main"}, 201)

	secret := func(name, v string) string {
		return e.do("POST", o+"/secrets", tok, map[string]any{"name": name, "value": v}, 201)["ref"].(string)
	}
	conn := func(name, prov string, cfg map[string]any, ref string) string {
		return m(e.do("POST", o+"/connections", tok, map[string]any{"name": name, "provider": prov, "secret_ref": ref, "config": cfg}, 201)["connection"])["id"].(string)
	}
	jc := conn("jk", "jenkins", map[string]any{"url": jk, "user": os.Getenv("AETHER_TEST_JENKINS_USER"), "allow_http": true}, secret("jk-token", os.Getenv("AETHER_TEST_JENKINS_TOKEN")))
	gc := conn("forge", "git", map[string]any{"url": gt, "user": "aeth", "allow_http": true}, secret("forge-token", gtok))
	wc := conn("wp", "woodpecker", map[string]any{"url": wp, "allow_http": true}, secret("wp-token", os.Getenv("AETHER_TEST_WOODPECKER_TOKEN")))
	base := map[string]any{"name": "greet", "source_connection_id": jc, "job": job, "git_connection_id": gc, "target_connection_id": wc,
		"repository": "aeth/" + repo, "environment": "development", "disable_source": true}

	// Input checks.
	e.do("POST", o+"/ci-migrations", tok, merge(base, map[string]any{"source_connection_id": gc}), 400) // git cannot export pipelines
	e.do("POST", o+"/ci-migrations", tok, merge(base, map[string]any{"target_connection_id": gc}), 400)
	e.do("POST", o+"/ci-migrations", tok, merge(base, map[string]any{"path": "../x.yaml"}), 400)

	get := func(id string) map[string]any { return e.do("GET", o+"/ci-migrations/"+id, tok, nil, 200) }
	// A dry run translates only.
	dry := e.do("POST", o+"/ci-migrations", tok, merge(base, map[string]any{"name": "greet-dry", "dry_run": true}), 202)
	e.drive(func() bool { s := get(dry["id"].(string))["status"]; return s == "planned" || s == "failed" })
	d := get(dry["id"].(string))
	rep := m(d["report"])
	wf := rep["workflow"].(string)
	if d["status"] != "planned" || !strings.Contains(wf, "TimerTrigger") || !strings.Contains(wf, "skip_clone: true") || !strings.Contains(wf, `$${GREETING:=hello}`) {
		t.Fatalf("dry run: %v\n%s", d["status"], wf)
	}
	if len(d["steps"].([]any)) != 0 {
		t.Fatalf("a dry run makes no changes: %v", d["steps"])
	}

	e.do("POST", o+"/members", tok, map[string]any{"email": "ann@example.test", "display_name": "ann", "role": "approver", "password": "long-enough-password"}, 201)
	appr := e.login("ann@example.test", "long-enough-password")
	mig := e.do("POST", o+"/ci-migrations", tok, base, 202)
	id := mig["id"].(string)
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		e.drive(func() bool { return true })
		cur := get(id)
		if s := cur["status"]; s == "completed" || s == "failed" {
			break
		}
		// Changes that policy holds for approval (disabling the Jenkins job: its impact is
		// unknown) wait for a second person, as they would in production.
		for _, st := range cur["steps"].([]any) {
			cid := m(st)["change_id"].(string)
			if e.changeStatus(tok, "acme", cid) == "awaiting_approval" {
				e.do("POST", o+"/changes/"+cid+"/approve", appr, map[string]any{"comment": "cutover"}, 200)
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	done := get(id)
	if done["status"] != "completed" || done["evidence_id"] == nil {
		r, _ := e.srv.DB.Pool.Query(e.ctx, `SELECT kind, status, attempt, coalesce(error,'') FROM jobs ORDER BY created_at`)
		for r.Next() {
			var k, s, er string
			var a int
			_ = r.Scan(&k, &s, &a, &er)
			t.Log(k, s, a, er)
		}
		r.Close()
		t.Fatalf("migration: %v %v %v", done["status"], done["error"], done["steps"])
	}
	steps := done["steps"].([]any)
	if len(steps) != 4 {
		t.Fatalf("steps: %v", steps)
	}
	for i, want := range []string{"commit", "activate", "validate", "disable_source"} {
		st := m(steps[i])
		if st["step"] != want || st["status"] != "succeeded" {
			t.Fatalf("step %d: %v", i, st)
		}
		ch := e.do("GET", o+"/changes/"+st["change_id"].(string), tok, nil, 200)
		if ch["origin"] != "migration" {
			t.Fatalf("change origin: %v", ch["origin"])
		}
	}
	// The workflow is on the forge, and the Jenkins job is disabled.
	req, _ = http.NewRequest("GET", jk+"/job/"+job+"/api/json?tree=buildable", nil)
	req.SetBasicAuth(os.Getenv("AETHER_TEST_JENKINS_USER"), os.Getenv("AETHER_TEST_JENKINS_TOKEN"))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(resp.Body)
	resp.Body.Close()
	if !strings.Contains(buf.String(), `"buildable":false`) {
		t.Fatalf("jenkins job still buildable: %s", buf.String())
	}
	giteaAPI(t, gt, gtok, "GET", "/repos/aeth/"+repo+"/contents/.woodpecker.yaml", nil, 200)
}
