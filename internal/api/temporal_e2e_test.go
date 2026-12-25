package api_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	enumspb "go.temporal.io/api/enums/v1"
	"go.temporal.io/sdk/client"

	"github.com/aetherion/aetherion/internal/providers"
	"github.com/aetherion/aetherion/internal/worker"
)

// TestTemporalDispatch runs jobs through a real Temporal server (CAP-KRN-005): a dispatcher
// starts one workflow per runnable job attempt, two Temporal workers with their own ids claim
// and run them, the change pipeline finishes as with polling workers, a second dispatch of
// the same attempts starts nothing, and the Temporal history holds job ids only.
func TestTemporalDispatch(t *testing.T) {
	hostPort := os.Getenv("AETHER_TEST_TEMPORAL")
	if hostPort == "" {
		t.Skip("AETHER_TEST_TEMPORAL not set (scripts/test-targets.sh temporal)")
	}
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	queue := "aeth-test-" + time.Now().Format("150405.000")
	cfg := worker.TemporalConfig{HostPort: hostPort, TaskQueue: queue, Interval: 200 * time.Millisecond}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	pools := []string{"discovery", "changes"}
	// One registry for all workers: the simulated provider keeps its state in memory, and
	// the two workers stand for two processes in front of the same real system.
	reg := providers.Default()
	mk := func(id string) *worker.Worker {
		return worker.New(worker.Config{ControlPlane: e.ts.URL, Token: workerTok, ID: id, Pools: pools, Concurrency: 2}, reg, log)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for _, id := range []string{"temporal-a", "temporal-b"} {
		w := mk(id)
		go func() { _ = w.RunTemporal(ctx, cfg) }()
	}
	c, err := client.Dial(client.Options{HostPort: hostPort})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	dispatcher := mk("temporal-dispatch")

	sim := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "tmp-sim", "provider": "simulated", "discover": true}, 201)["connection"])["id"].(string)
	var cid string
	started := 0
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		n, err := dispatcher.Dispatch(ctx, c, cfg)
		if err != nil {
			t.Fatal(err)
		}
		started += n
		_, _ = e.srv.Dispatcher.DeliverBatch(ctx, 100)
		if cid == "" {
			if items := e.do("GET", o+"/entities?type=k8s.deployment", tok, nil, 200)["items"].([]any); len(items) > 0 {
				cid = e.do("POST", o+"/changes", tok, map[string]any{"connection_id": sim, "operation": "simulated.scale_deployment", "environment": "development",
					"params": map[string]any{"deployment": "search", "replicas": 5}}, 201)["id"].(string)
			}
		} else if s := e.changeStatus(tok, "acme", cid); s == "succeeded" || s == "failed" || s == "policy_denied" {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if cid == "" || e.changeStatus(tok, "acme", cid) != "succeeded" {
		r, _ := e.srv.DB.Pool.Query(ctx, `SELECT kind, status, attempt, coalesce(lease_owner,''), coalesce(error,'') FROM jobs`)
		for r.Next() {
			var k, s, lo, er string
			var a int
			_ = r.Scan(&k, &s, &a, &lo, &er)
			t.Log(k, s, a, lo, er)
		}
		r.Close()
		t.Fatalf("change through Temporal: %q %s", cid, e.changeStatus(tok, "acme", cid))
	}
	if started < 3 { // discovery, plan, apply (verify may follow)
		t.Fatalf("workflows started: %d", started)
	}

	// Every job ran on a Temporal worker, and each attempt was dispatched once.
	var owners []string
	rows, err := e.srv.DB.Pool.Query(ctx, `SELECT id::text, attempt, lease_owner FROM jobs WHERE status='succeeded' ORDER BY created_at`)
	if err != nil {
		t.Fatal(err)
	}
	type jr struct {
		id      string
		attempt int
		owner   *string
	}
	var done []jr
	for rows.Next() {
		var j jr
		if err := rows.Scan(&j.id, &j.attempt, &j.owner); err != nil {
			t.Fatal(err)
		}
		done = append(done, j)
	}
	rows.Close()
	if len(done) < 3 {
		t.Fatalf("succeeded jobs: %d", len(done))
	}
	for _, j := range done {
		if j.owner != nil {
			owners = append(owners, *j.owner)
			if !strings.HasPrefix(*j.owner, "temporal-") || *j.owner == "temporal-dispatch" {
				t.Fatalf("job %s ran on %s", j.id, *j.owner)
			}
		}
		desc, err := c.DescribeWorkflowExecution(ctx, worker.TemporalWorkflowID(j.id, j.attempt), "")
		if err != nil {
			t.Fatalf("workflow of job %s: %v", j.id, err)
		}
		if st := desc.WorkflowExecutionInfo.Status; st != enumspb.WORKFLOW_EXECUTION_STATUS_COMPLETED {
			t.Fatalf("workflow of job %s: %v", j.id, st)
		}
		// The history carries the job id, attempt and pools, never inputs.
		it := c.GetWorkflowHistory(ctx, worker.TemporalWorkflowID(j.id, j.attempt), "", false, enumspb.HISTORY_EVENT_FILTER_TYPE_ALL_EVENT)
		for it.HasNext() {
			ev, err := it.Next()
			if err != nil {
				t.Fatal(err)
			}
			if a := ev.GetWorkflowExecutionStartedEventAttributes(); a != nil {
				var task map[string]any
				if err := json.Unmarshal(a.Input.Payloads[0].Data, &task); err != nil {
					t.Fatal(err)
				}
				if len(task) != 3 || task["job_id"] != j.id {
					t.Fatalf("workflow input: %v", task)
				}
			}
		}
	}
	if len(owners) == 0 {
		t.Fatal("no lease owners recorded")
	}
	if n, err := dispatcher.Dispatch(ctx, c, cfg); err != nil || n != 0 {
		t.Fatalf("re-dispatch started %d: %v", n, err)
	}
}
