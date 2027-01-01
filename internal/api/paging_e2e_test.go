package api_test

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"gopkg.in/yaml.v3"

	"github.com/aetherion/aetherion/internal/platform/ids"
)

// code is the status of a request without a body.
func (e *env) code(method, path, tok string) int {
	e.t.Helper()
	req, err := http.NewRequest(method, e.ts.URL+path, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

// Every list that takes `before` refuses a value that is not an id, and answers with an
// empty page after an entry that does not exist. This also runs the paging SQL of each list.
func TestEveryPagedListTakesACursor(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	b, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		Paths map[string]struct {
			Get struct {
				OperationID string           `yaml:"operationId"`
				Parameters  []map[string]any `yaml:"parameters"`
			} `yaml:"get"`
		} `yaml:"paths"`
	}
	if err := yaml.Unmarshal(b, &spec); err != nil {
		t.Fatal(err)
	}
	// Query parameters without which a list answers 400.
	need := map[string]string{"/orgs/{org}/quality/findings": "&repo=none", "/orgs/{org}/quality/coverage": "&repo=none", "/orgs/{org}/quality/profiles": "&repo=none", "/orgs/{org}/quality/contracts": "&repo=none"}
	n := 0
	for path, item := range spec.Paths {
		paged := false
		for _, p := range item.Get.Parameters {
			paged = paged || p["$ref"] == "#/components/parameters/before"
		}
		if !paged {
			continue
		}
		n++
		t.Run(item.Get.OperationID, func(t *testing.T) {
			e.t = t
			u := "/api/v1" + strings.ReplaceAll(strings.ReplaceAll(path, "{org}", "acme"), "{id}", ids.New())
			if !strings.HasSuffix(path, "/advisories") { // advisories are identified by their public ids
				e.do("GET", u+"?before=nope"+need[path], tok, nil, 400)
			}
			want := 200
			if strings.Contains(path[len("/orgs/{org}"):], "{") && e.code("GET", u, tok) == 404 {
				want = 404 // the parent does not exist
			}
			out := e.do("GET", u+"?before="+ids.New()+need[path], tok, nil, want)
			if l, ok := out["items"].([]any); want == 200 && ok && len(l) != 0 {
				t.Fatalf("a page after an unknown entry lists %d entries", len(l))
			}
		})
	}
	if n < 70 {
		t.Fatalf("only %d paged lists found", n)
	}
}

// Following the pages reaches every record exactly once, also when many share one time.
func TestPagesReachEveryRecord(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	org := e.orgID("acme")
	scan := ids.New()
	err := e.srv.DB.System(e.ctx, func(tx pgx.Tx) error {
		for _, q := range []string{
			`INSERT INTO pm_items (id,tenant_id,cell_id,key,type,title,status,reporter,rank,estimate) SELECT gen_random_uuid(),$1,'cell-test','PG-'||n,CASE WHEN n%50=0 THEN 'epic' ELSE 'task' END,'item '||n,'todo','t',n/10,1 FROM generate_series(1,450) n`,
			`INSERT INTO ops_tasks (id,tenant_id,cell_id,title,source,status,due_at,created_by) SELECT gen_random_uuid(),$1,'cell-test','task '||n,'manual',CASE WHEN n%3=0 THEN 'done' ELSE 'open' END,CASE WHEN n%2=0 THEN now() END,'t' FROM generate_series(1,620) n`,
			`INSERT INTO alerts (id,tenant_id,cell_id,source,fingerprint,title,severity,status,first_at,last_at) SELECT gen_random_uuid(),$1,'cell-test','t','f'||n,'a'||n,'warning','firing',now(),now() FROM generate_series(1,230) n`,
			`INSERT INTO cq_scans (id,tenant_id,cell_id,repo,commit_sha,format,tool,category,findings,new_findings,created_by) SELECT '` + scan + `',$1,'cell-test','big','abcdef1','sarif','t','sast',260,0,'t'`,
			`INSERT INTO cq_findings (id,tenant_id,cell_id,scan_id,fingerprint,rule_id,level,severity,message,file,category,is_new) SELECT gen_random_uuid(),$1,'cell-test','` + scan + `','f'||n,CASE WHEN n%2=0 THEN 'quiet' ELSE 'loud' END,'error',CASE WHEN n%3=0 THEN 'low' ELSE 'high' END,'m','same.go','sast',false FROM generate_series(1,260) n`,
			`INSERT INTO cq_suppressions (id,tenant_id,cell_id,repo,rule_id,reason,created_by) SELECT gen_random_uuid(),$1,'cell-test','big','quiet','checked by a person','t'`,
		} {
			if _, err := tx.Exec(e.ctx, q, org); err != nil {
				return fmt.Errorf("%w: %s", err, q[:60])
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	all := func(path, params string, size int) int {
		t.Helper()
		seen, before := map[string]bool{}, ""
		for page := 0; page < 50; page++ {
			l := list(e.do("GET", "/api/v1/orgs/acme"+path+"?limit="+fmt.Sprint(size)+params+"&before="+url.QueryEscape(before), tok, nil, 200), "items")
			for _, x := range l {
				id := x.(map[string]any)["id"].(string)
				if seen[id] {
					t.Fatalf("%s lists %s twice", path, id)
				}
				seen[id], before = true, id
			}
			if len(l) == 0 {
				return len(seen)
			}
		}
		t.Fatalf("%s never ends", path)
		return 0
	}
	for _, c := range []struct {
		path, params string
		size, want   int
	}{
		{"/work/items", "", 100, 450}, {"/work/items", "&type=epic", 4, 9}, {"/ops-tasks", "", 100, 620}, {"/alerts", "", 100, 230},
		{"/quality/findings", "&repo=big", 100, 260}, {"/quality/findings", "&repo=big&status=open", 100, 130}, {"/quality/findings", "&repo=big&status=suppressed", 7, 130},
	} {
		if n := all(c.path, c.params, c.size); n != c.want {
			t.Errorf("%s%s: %d records reached, want %d", c.path, c.params, n, c.want)
		}
	}
	// A page is short only at the end, also when the status is worked out after reading.
	if l := list(e.do("GET", "/api/v1/orgs/acme/quality/findings?repo=big&status=open&limit=100", tok, nil, 200), "items"); len(l) != 100 {
		t.Errorf("first page of open findings has %d entries, want 100", len(l))
	}
	// The board counts every ticket and carries the first 200 of a column.
	for _, c := range list(e.do("GET", "/api/v1/orgs/acme/work/board", tok, nil, 200), "columns") {
		if c := c.(map[string]any); c["status"] == "todo" && (c["count"] != 441.0 || c["points"] != 441.0 || len(list(c, "items")) != 200) {
			t.Errorf("board column: count %v, points %v, %d items", c["count"], c["points"], len(list(c, "items")))
		}
	}
}
