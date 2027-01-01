package api_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/celldir"
	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/internal/workflow"
)

// enqueue adds a job with no handler and nothing waiting before it.
func (e *env) enqueue(org, pool, kind string, in map[string]any) {
	e.t.Helper()
	id := e.orgID(org)
	if err := e.srv.DB.InTenant(e.ctx, id, func(tx pgx.Tx) error {
		_, err := e.srv.Engine.Enqueue(e.ctx, tx, workflow.Spec{TenantID: id, CellID: "c", Pool: pool, Kind: kind, Key: kind, Input: in, MaxAttempts: 3})
		return err
	}); err != nil {
		e.t.Fatal(err)
	}
}

// A change that is cancelled while a worker plans it stays cancelled, and the worker can still
// hand in its result: before, the report was refused and the job was tried again and again.
func TestCancelWhilePlanning(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	conn := simConnection(e, tok, nil)
	for _, outcome := range []string{"complete", "fail", "expire"} {
		t.Run(outcome, func(t *testing.T) {
			id := scaleCheckout(e, tok, conn, "development", 5, nil)
			j, err := e.srv.Engine.Claim(e.ctx, []string{"changes"}, "w1", time.Minute)
			if err != nil || j == nil {
				t.Fatal(j, err)
			}
			e.do("POST", acme+"/changes/"+id+"/cancel", tok, map[string]any{"reason": "no"}, 200)
			want := "failed"
			switch outcome {
			case "complete":
				want, err = "succeeded", e.srv.Engine.Complete(e.ctx, j.ID, "w1", json.RawMessage(`{"plan":{"summary":"x","exact":true}}`), j.Attempt)
			case "fail":
				err = e.srv.Engine.FailWith(e.ctx, j.ID, "w1", workflow.Failure{Class: workflow.ClassTransient, Msg: "timeout", Attempt: j.Attempt})
			case "expire":
				execSQL(e, `UPDATE jobs SET attempt=max_attempts, lease_expires_at=now()-interval '1 second' WHERE id=$1`, j.ID)
				err = e.srv.Engine.Expire(e.ctx)
			}
			if err != nil {
				t.Fatal(err)
			}
			var st string
			e.sys(`SELECT status FROM jobs WHERE id=$1`, &st, j.ID)
			if st != want || e.changeStatus(tok, "acme", id) != "cancelled" {
				t.Fatalf("job %s (want %s), change %s", st, want, e.changeStatus(tok, "acme", id))
			}
		})
	}
}

// One worker can hold a lapsed and a fresh attempt of a job. Only the fresh one may speak for it.
func TestLapsedAttemptCannotSpeak(t *testing.T) {
	e := setup(t)
	e.enqueue("acme", "zz", "zz.none", map[string]any{})
	old, err := e.srv.Engine.Claim(e.ctx, []string{"zz"}, "w1", time.Millisecond)
	if err != nil || old == nil {
		t.Fatal(old, err)
	}
	time.Sleep(20 * time.Millisecond)
	now, err := e.srv.Engine.Claim(e.ctx, []string{"zz"}, "w1", time.Minute)
	if err != nil || now == nil || now.ID != old.ID || now.Attempt != old.Attempt+1 {
		t.Fatalf("the lapsed job is claimed again: %v %v", now, err)
	}
	// Through the worker API, the way a worker says which attempt it speaks for.
	call := func(attempt, path, body string, want int) {
		t.Helper()
		e.raw("POST", "/worker/v1/jobs/"+old.ID+path, workerTok, []byte(body),
			map[string]string{"X-Aether-Worker-ID": "w1", "Content-Type": "application/json", jobs.AttemptHeader: attempt}, want)
	}
	call("1", "/heartbeat", `{}`, 409)
	call("1", "/complete", `{"result":{"stale":true}}`, 409)
	call("1", "/fail", `{"class":"permanent","message":"x"}`, 409)
	call("1", "/credentials", `{}`, 409)
	call("2", "/heartbeat", `{}`, 204)
	call("2", "/complete", `{"result":{"fresh":true}}`, 204)
	var got string
	e.sys(`SELECT result::text FROM jobs WHERE id=$1`, &got, old.ID)
	if !strings.Contains(got, "fresh") {
		t.Fatalf("result: %s", got)
	}
}

// A connection pinned to a site gives its credential to that site's agents only, whatever part it
// plays in the job, and also when it moved after the job was queued.
func TestSiteCredentialsStayAtTheSite(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	e.do("POST", acme+"/secrets", tok, map[string]any{"name": "edge", "value": "edge-only-secret"}, 201)
	conn := func(name string, extra map[string]any) string {
		body := map[string]any{"name": name, "provider": "simulated", "discover": false}
		for k, v := range extra {
			body[k] = v
		}
		return m(e.do("POST", acme+"/connections", tok, body, 201)["connection"])["id"].(string)
	}
	central := conn("central", nil)
	edge := conn("edge", map[string]any{"site": "plant-7", "secret_ref": "local:edge"})
	for _, f := range []string{"target", "loki", "prometheus", "builder", "tracker"} {
		e.enqueue("acme", "zz", "zz."+f, map[string]any{"connection": map[string]any{"id": central}, f: map[string]any{"id": edge}})
	}
	if j, err := e.srv.Engine.Claim(e.ctx, []string{"zz"}, "central-1", time.Minute); err != nil || j != nil {
		t.Fatalf("a central worker must not get a job that needs the site: %v %v", j, err)
	}
	moved := conn("moved", map[string]any{"secret_ref": "local:edge"})
	e.enqueue("acme", "zz", "zz.moved", map[string]any{"connection": map[string]any{"id": moved}})
	j, err := e.srv.Engine.Claim(e.ctx, []string{"zz"}, "central-1", time.Minute)
	if err != nil || j == nil {
		t.Fatal(j, err)
	}
	creds := func(want int) string {
		b, _ := json.Marshal(e.raw("POST", "/worker/v1/jobs/"+j.ID+"/credentials", workerTok, []byte(`{}`),
			map[string]string{"X-Aether-Worker-ID": "central-1", "Content-Type": "application/json"}, want))
		return string(b)
	}
	if !strings.Contains(creds(200), "edge-only-secret") {
		t.Fatal("a connection without a site works as before")
	}
	execSQL(e, `UPDATE connections SET site='plant-7' WHERE id=$1`, moved)
	if strings.Contains(creds(424), "edge-only-secret") {
		t.Fatal("the credential left its site")
	}
}

// A worker from a newer release is turned away before it takes a job.
func TestWorkerProtocolIsChecked(t *testing.T) {
	e := setup(t)
	for v, want := range map[string]int{"": 204, "1": 204, "2": 204, "0": http.StatusUpgradeRequired, "99": http.StatusUpgradeRequired, "x": http.StatusUpgradeRequired} {
		h := map[string]string{"X-Aether-Worker-ID": "w1", "Content-Type": "application/json"}
		if v != "" {
			h[jobs.ProtocolHeader] = v
		}
		e.raw("POST", "/worker/v1/claim", workerTok, []byte(`{"pools":["none"]}`), h, want)
	}
}

// A cell that cannot read its database keeps its organizations, and an old report or an old token
// changes nothing.
func TestCellKeepsItsOrganizations(t *testing.T) {
	e := setup(t)
	now := time.Now()
	if err := e.srv.DB.System(e.ctx, func(tx pgx.Tx) error {
		reg := func(id string) string {
			_, tok, err := celldir.Register(e.ctx, tx, "a", celldir.CellInput{ID: id, Name: id, Kind: "customer", PublicURL: "https://" + id + ".example.test"})
			if err != nil {
				t.Fatal(err)
			}
			return tok
		}
		report := func(tok, id string, ready bool, at time.Time, want int, orgs ...string) {
			t.Helper()
			_, err := celldir.Accept(e.ctx, tx, tok, celldir.Report{CellID: id, Ready: ready, GeneratedAt: at, Orgs: orgs})
			got := 200
			var de *celldir.Error
			if errors.As(err, &de) {
				got = de.Code
			} else if err != nil {
				t.Fatal(err)
			}
			if got != want {
				t.Fatalf("%s report: %d (%v), want %d", id, got, err, want)
			}
		}
		served := func(want string) {
			t.Helper()
			var got string
			if err := tx.QueryRow(e.ctx, `SELECT cell_id FROM directory_routes WHERE org_slug='bank'`).Scan(&got); err != nil || got != want {
				t.Fatalf("bank is served by %q (%v), want %s", got, err, want)
			}
		}
		t1, t2 := reg("eu-1"), reg("other-1")
		report(t1, "eu-1", true, now.Add(-time.Minute), 200, "bank")
		report(t1, "eu-1", false, now.Add(-30*time.Second), 200)
		served("eu-1")
		report(t2, "other-1", true, now, 200, "bank")
		served("eu-1")
		report(t1, "eu-1", true, now.Add(-time.Hour), 409)
		served("eu-1")
		t3, err := celldir.RotateToken(e.ctx, tx, "eu-1")
		if err != nil {
			t.Fatal(err)
		}
		report(t1, "eu-1", true, now.Add(-time.Second), 401)
		report(t3, "eu-1", true, now.Add(-time.Second), 200, "bank")
		served("eu-1")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// Cutting entries off the end of the audit chain leaves a chain that is consistent in itself. The
// signed anchor shows that there was more.
func TestTruncatedAuditChainIsNoticed(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	for _, n := range []string{"aaa", "bbb", "ccc"} {
		e.do("POST", acme+"/projects", tok, map[string]any{"slug": n, "name": n}, 201)
	}
	e.do("POST", acme+"/audit/anchors", tok, map[string]any{}, 201)
	if v := e.do("GET", acme+"/audit/anchors/verify", tok, nil, 200); v["valid"] != true {
		t.Fatalf("untouched: %v", v)
	}
	// The anchor is evidence as well, so an evidence vault gets a copy outside this database.
	var kept int
	e.sys(`SELECT count(*) FROM evidence WHERE kind='audit_anchor' AND tenant_id=$1`, &kept, e.orgID("acme"))
	if kept != 1 {
		t.Fatalf("%d anchors kept as evidence", kept)
	}
	if err := e.srv.DB.System(e.ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(e.ctx, `SET LOCAL app.audit_maintenance='on'`); err != nil {
			return err
		}
		_, err := tx.Exec(e.ctx, `DELETE FROM audit_log WHERE tenant_id=$1 AND seq > 2`, e.orgID("acme"))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	v := e.do("GET", acme+"/audit/anchors/verify", tok, nil, 200)
	if v["valid"] != false || m(list(v, "anchors")[0])["status"] != "missing" {
		t.Fatalf("a truncated chain must not verify: %v", v)
	}
}
