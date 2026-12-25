package api_test

// Model training as an MLOps pipeline end to end (CAP-AIC-011, CAP-AIC-012, CAP-AIC-013): a
// real Gitea repository holds a stdlib-Python training script; a worker runs it in a real
// Docker sandbox with no network, records each run in a live MLflow server (params, metrics,
// commit, model files), registers a version only when the metric gate passes, and opens the
// change that points the "champion" alias at it. Runs wait in a priority queue with a
// concurrency limit of one.

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

const trainScript = `import json, os, socket
rows = [tuple(map(float, l.split(","))) for l in open("data.csv").read().split()[1:]]
xs, ys = [r[0] for r in rows], [r[1] for r in rows]
n = len(rows); mx = sum(xs)/n; my = sum(ys)/n
w = sum((x-mx)*(y-my) for x, y in rows) / sum((x-mx)**2 for x in xs)
b = my - w*mx
scale = float(os.environ.get("AETH_PARAM_NOISE", "0"))
pred = [w*x + b + scale*((i % 3) - 1) for i, x in enumerate(xs)]
ss_res = sum((y-p)**2 for y, p in zip(ys, pred)); ss_tot = sum((y-my)**2 for y in ys)
try:
    socket.create_connection(("1.1.1.1", 80), timeout=2); net = 1
except Exception:
    net = 0
creds = sum(1 for k in os.environ if any(s in k for s in ("TOKEN", "SECRET", "PASSWORD", "AETHER_")))
out = os.environ["AETH_OUTPUT_DIR"]
json.dump({"metrics": {"r2": 1 - ss_res/ss_tot, "rmse": (ss_res/n) ** 0.5, "network_open": net, "credentials_seen": creds}}, open(out + "/metrics.json", "w"))
json.dump({"w": w, "b": b}, open(out + "/model/model.json", "w"))
open(out + "/model/MLmodel", "w").write("flavors:\n  python_function: {}\n")
print("trained", w, b)
`

func TestModelTrainingPipeline(t *testing.T) {
	gitea, gtok := os.Getenv("AETHER_TEST_GITEA_A"), os.Getenv("AETHER_TEST_GITEA_A_TOKEN")
	dock, image, mlflow := os.Getenv("AETHER_TEST_DOCKER_HOST"), os.Getenv("AETHER_TEST_DOCS_IMAGE"), os.Getenv("AETHER_TEST_MLFLOW")
	if gitea == "" || dock == "" || image == "" || mlflow == "" {
		t.Skip("SKIPPED: needs scripts/test-targets.sh git docs mlflow and AETHER_TEST_DOCKER_HOST")
	}
	repo := fmt.Sprintf("train%d", time.Now().UnixNano()%1e8)
	giteaAPI(t, gitea, gtok, "POST", "/user/repos", map[string]any{"name": repo, "auto_init": true, "default_branch": "main", "private": true}, 201)
	data := "x,y\n"
	for i := 0; i < 30; i++ {
		data += fmt.Sprintf("%d,%g\n", i, 3*float64(i)+2)
	}
	var changes []map[string]any
	for p, c := range map[string]string{"model/train.py": trainScript, "model/data.csv": data, "model/fail.py": "raise SystemExit(3)\n",
		"model/slow.py": "import time\ntime.sleep(4)\n" + trainScript} {
		changes = append(changes, map[string]any{"operation": "create", "path": p, "content": base64.StdEncoding.EncodeToString([]byte(c))})
	}
	giteaAPI(t, gitea, gtok, "POST", "/repos/aeth/"+repo+"/contents", map[string]any{"branch": "main", "message": "training", "files": changes}, 201)

	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }
	e.do("POST", o+"/members", tok, map[string]any{"email": "appr-ml@example.test", "display_name": "Approver", "role": "approver", "password": "long-enough-password"}, 201)
	appr := e.login("appr-ml@example.test", "long-enough-password")
	ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": "gitea-token", "value": gtok}, 201)["ref"].(string)
	gitConn := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "ml-git", "provider": "git", "secret_ref": ref,
		"config": map[string]any{"url": gitea, "user": "aeth", "allow_http": true, "repositories": []string{"aeth/" + repo}}}, 201)["connection"])["id"].(string)
	builder := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "train-host", "provider": "docker",
		"config": map[string]any{"host": dock, "allow_local_socket": true}}, 201)["connection"])["id"].(string)
	tracker := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "mlflow", "provider": "mlflow", "discover": true,
		"config": map[string]any{"url": mlflow, "allow_http": true}}, 201)["connection"])["id"].(string)
	e.drive(func() bool {
		return m(e.do("GET", o+"/connections/"+tracker, tok, nil, 200)["connection"])["status"] == "connected"
	})
	model := "demand-" + repo
	min := 0.99
	base := map[string]any{"git_connection_id": gitConn, "repository": "aeth/" + repo, "path": "model", "builder_connection_id": builder,
		"image": image, "tracker_connection_id": tracker, "experiment": "demand-" + repo, "cpus": 1, "memory_mb": 512, "timeout_s": 120}
	start := func(extra map[string]any, want int) map[string]any {
		return e.do("POST", o+"/ml/training-runs", tok, merge(base, extra), want)
	}
	// Validation.
	start(map[string]any{"name": "x1", "command": []string{}}, 400)
	start(map[string]any{"name": "x1", "command": []string{"python3", "train.py"}, "params": map[string]any{"api_token": "x"}}, 400)
	start(map[string]any{"name": "x1", "command": []string{"python3", "train.py"}, "gate": map[string]any{"metric": "r2", "min": min}}, 400) // gate needs register_model
	start(map[string]any{"name": "x1", "command": []string{"python3", "train.py"}, "tracker_connection_id": builder}, 400)
	e.do("PUT", o+"/ml/training-settings", tok, map[string]any{"max_concurrent": 0}, 400)
	e.do("PUT", o+"/ml/training-settings", tok, map[string]any{"max_concurrent": 1}, 200)

	// The queue: one at a time; higher priority first; a queued run can be cancelled.
	gated := map[string]any{"register_model": model, "gate": map[string]any{"metric": "r2", "min": min}, "promote_alias": "champion"}
	a := m(start(merge(gated, map[string]any{"name": "fit-a", "command": []string{"python3", "slow.py"}, "params": map[string]any{"noise": "0"}}), 202)["run"])
	b := m(start(map[string]any{"name": "fit-b", "command": []string{"python3", "train.py"}}, 202)["run"])
	c := m(start(merge(gated, map[string]any{"name": "fit-c", "command": []string{"python3", "train.py"}, "params": map[string]any{"noise": "20"}, "priority": 5}), 202)["run"])
	get := func(id string) map[string]any { return m(e.do("GET", o+"/ml/training-runs/"+id, tok, nil, 200)["run"]) }
	b, c = get(b["id"].(string)), get(c["id"].(string))
	if a["status"] != "running" || b["status"] != "queued" || c["status"] != "queued" || c["queue_position"].(float64) != 1 || b["queue_position"].(float64) != 2 {
		t.Fatalf("queue: %v / %v / %v", a, b, c)
	}
	if r := m(e.do("POST", o+"/ml/training-runs/"+b["id"].(string)+"/cancel", tok, nil, 200)["run"]); r["status"] != "cancelled" {
		t.Fatalf("cancel: %v", r)
	}
	e.do("POST", o+"/ml/training-runs/"+a["id"].(string)+"/cancel", tok, nil, 409)
	wait := func(id string) map[string]any {
		var r map[string]any
		e.drive(func() bool { r = get(id); return r["status"] != "running" && r["status"] != "queued" })
		return r
	}
	// While A runs, C waits.
	if r := get(c["id"].(string)); r["status"] != "queued" {
		t.Fatalf("c ran beside a: %v", r)
	}
	ra := wait(a["id"].(string))
	mt := m(ra["metrics"])
	if ra["status"] != "succeeded" || ra["model_version"] != "1" || mt["r2"].(float64) < 0.999 || mt["network_open"].(float64) != 0 ||
		mt["credentials_seen"].(float64) != 0 || len(ra["commit"].(string)) != 40 || ra["evidence_id"] == nil || m(ra["gate_result"])["passed"] != true {
		t.Fatalf("run a: %s", toJSON(ra))
	}
	// MLflow has the run with the platform's tags, and the version points at its model files.
	run := mlflowGet(t, mlflow, "/runs/get?run_id="+ra["tracker_run_id"].(string))["run"].(map[string]any)
	tags := map[string]string{}
	for _, x := range run["data"].(map[string]any)["tags"].([]any) {
		tags[x.(map[string]any)["key"].(string)] = x.(map[string]any)["value"].(string)
	}
	if tags["aetherion.training_run"] != ra["id"] || tags["mlflow.source.git.commit"] != ra["commit"] || run["info"].(map[string]any)["status"] != "FINISHED" {
		t.Fatalf("mlflow run: %v", run)
	}
	res, err := http.Get(mlflow + "/get-artifact?path=model/model.json&run_uuid=" + url.QueryEscape(ra["tracker_run_id"].(string)))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	var weights map[string]float64
	if json.Unmarshal(body, &weights) != nil || weights["w"] < 2.99 || weights["w"] > 3.01 {
		t.Fatalf("model file: %s", body)
	}
	// The promotion is an ordinary change: approved by someone else when policy asks, then applied.
	chID := ra["promotion_change_id"].(string)
	ch := e.waitTerminal(tok, "acme", chID)
	if ch["status"] == "awaiting_approval" {
		e.do("POST", o+"/changes/"+chID+"/approve", appr, map[string]any{"comment": "metrics ok"}, 200)
		ch = e.waitTerminal(tok, "acme", chID)
	}
	if ch["status"] != "succeeded" || ch["operation"] != "mlflow.set_alias" {
		t.Fatalf("promotion change: %v", ch)
	}
	if v := mlflowGet(t, mlflow, "/registered-models/alias?name="+model+"&alias=champion")["model_version"].(map[string]any)["version"]; v != "1" {
		t.Fatalf("alias: %v", v)
	}
	// C then ran: noisy, so the gate holds the model back and nothing is registered or promoted.
	rc := wait(c["id"].(string))
	if rc["status"] != "gate_failed" || rc["model_version"] != nil || rc["promotion_change_id"] != nil || !strings.Contains(rc["error"].(string), "below the minimum") {
		t.Fatalf("run c: %s", toJSON(rc))
	}
	// A failing command is a failed run, recorded as FAILED in MLflow.
	rf := wait(m(start(map[string]any{"name": "fit-f", "command": []string{"python3", "fail.py"}}, 202)["run"])["id"].(string))
	if rf["status"] != "failed" || rf["exit_code"].(float64) != 3 {
		t.Fatalf("failed run: %s", toJSON(rf))
	}
	if st := mlflowGet(t, mlflow, "/runs/get?run_id="+rf["tracker_run_id"].(string))["run"].(map[string]any)["info"].(map[string]any)["status"]; st != "FAILED" {
		t.Fatalf("failed run in mlflow: %v", st)
	}
	if items := e.do("GET", o+"/ml/training-runs?status=succeeded", tok, nil, 200)["items"].([]any); len(items) != 1 {
		t.Fatalf("list: %d", len(items))
	}
}

func mlflowGet(t *testing.T, base, path string) map[string]any {
	t.Helper()
	resp, err := http.Get(base + "/api/2.0/mlflow" + path)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out := map[string]any{}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if resp.StatusCode != 200 {
		t.Fatalf("%s: %d %v", path, resp.StatusCode, out)
	}
	return out
}
