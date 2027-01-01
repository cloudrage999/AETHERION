package api_test

// Attack sweeps over the whole public API. The list of operations comes from api/openapi.yaml,
// which TestOpenAPICoversRoutes keeps equal to what the server serves, so a new operation is
// attacked from the day it is added:
//
//   - TestEveryOperationNeedsALogin: nobody gets in without a session.
//   - TestEveryOperationChecksItsPermission: a viewer and a read-only token are refused wherever
//     the documented permission is not theirs, and an outsider does not learn that the
//     organization exists.
//   - TestNoOperationReachesAnotherOrganization: the owner of one organization tries the ids of
//     another organization's records in every path and every body.
//   - TestHostileInputIsRefusedCleanly: broken, oversized and malicious input never causes an
//     internal error and never shows database details.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"gopkg.in/yaml.v3"

	"github.com/aetherion/aetherion/internal/authz"
	"github.com/aetherion/aetherion/internal/platform/httpx"
)

type operation struct {
	Method, Path, Perm string
	Public             bool
	Body               map[string]any // schema of the JSON body, nil when there is none
}

func (o operation) String() string { return o.Method + " " + o.Path }

// at fills the path's parameters: the organization, and id for every other one.
func (o operation) at(org, id string) string {
	p := strings.ReplaceAll(o.Path, "{org}", org)
	return "/api/v1" + pathParam.ReplaceAllLiteralString(p, url.PathEscape(id))
}

var pathParam = regexp.MustCompile(`\{[^}]+\}`)

// wellFormed is at with numbers where the path counts something, and the query some lists require.
func (o operation) wellFormed(org string) string {
	p := strings.NewReplacer("{index}", "1", "{version}", "1").Replace(o.Path)
	p = operation{Path: p}.at(org, uuid.NewString())
	return p + "?" + url.Values{"a": {uuid.NewString()}, "b": {uuid.NewString()}, "from": {"1"}, "to": {"2"}}.Encode()
}

// plausible is a body that fits the schema.
func (o operation) plausible() []byte {
	// Operations whose document says only "an object" and that look at it before the permission.
	if b, ok := map[string]string{
		"POST /orgs/{org}/ai/endpoints/from-workload":             `{"entity_id":"` + uuid.NewString() + `","name":"x"}`,
		"POST /orgs/{org}/alerts":                                 `{"alerts":[{"title":"x","severity":"high"}]}`,
		"POST /orgs/{org}/alerts/alertmanager":                    `{"alerts":[{"status":"firing","labels":{"alertname":"x"}}]}`,
		"POST /orgs/{org}/migrations/{id}/approvals/{aid}/decide": `{"decision":"approve"}`,
	}[o.String()]; ok {
		return []byte(b)
	}
	if o.Body == nil {
		return []byte("{}")
	}
	b, _ := json.Marshal(sample(o.Body, "", func(string) string { return uuid.NewString() }))
	return b
}

func operations(t *testing.T) []operation {
	t.Helper()
	raw, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var spec map[string]any
	if err := yaml.Unmarshal(raw, &spec); err != nil {
		t.Fatal(err)
	}
	var out []operation
	for p, ops := range spec["paths"].(map[string]any) {
		for m, v := range ops.(map[string]any) {
			if m == "parameters" {
				continue
			}
			op := v.(map[string]any)
			o := operation{Method: strings.ToUpper(m), Path: p}
			o.Perm, _ = op["x-permission"].(string)
			if sec, ok := op["security"].([]any); ok && len(sec) == 0 {
				o.Public = true
			}
			if rb, ok := op["requestBody"].(map[string]any); ok {
				if js, ok := rb["content"].(map[string]any)["application/json"].(map[string]any); ok {
					o.Body, _ = js["schema"].(map[string]any)
				}
				if o.Body == nil {
					o.Body = map[string]any{"type": "object"}
				}
				o.Body = deref(spec, o.Body, 0).(map[string]any)
			}
			out = append(out, o)
		}
	}
	if len(out) < 800 {
		t.Fatalf("read only %d operations from api/openapi.yaml", len(out))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}

func deref(spec map[string]any, v any, depth int) any {
	if depth > 8 {
		return map[string]any{}
	}
	switch x := v.(type) {
	case map[string]any:
		if ref, ok := x["$ref"].(string); ok {
			cur := any(spec)
			for _, k := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
				cur = cur.(map[string]any)[k]
			}
			return deref(spec, cur, depth+1)
		}
		out := map[string]any{}
		for k, c := range x {
			out[k] = deref(spec, c, depth+1)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, c := range x {
			out[i] = deref(spec, c, depth+1)
		}
		return out
	}
	return v
}

// learnBodies replaces each operation's documented body with what the server really reads: many
// operations document only "an object". Each is called once with an empty body as an owner.
func (e *env) learnBodies(ops []operation, tok, org, id string) {
	e.t.Helper()
	var mu sync.Mutex
	types := map[string]reflect.Type{}
	httpx.OnDecode = func(r *http.Request, v any) {
		mu.Lock()
		defer mu.Unlock()
		types[r.Pattern] = reflect.TypeOf(v).Elem()
	}
	defer func() { httpx.OnDecode = nil }()
	n := 0
	for i, o := range ops {
		if o.Method == "GET" || o.Public || disruptive(o) {
			continue
		}
		if _, err := e.call(o.Method, o.at(org, id), tok, "", []byte("{}")); err != nil {
			e.t.Fatal(err)
		}
		ty := types[o.Method+" /api/v1"+o.Path]
		if ty == nil || ty.Kind() != reflect.Struct {
			continue
		}
		n++
		real := schemaOf(ty, 0)
		if doc, ok := o.Body["properties"].(map[string]any); ok {
			for k, v := range doc { // the document knows the allowed values
				if _, ok := real["properties"].(map[string]any)[k]; ok {
					real["properties"].(map[string]any)[k] = v
				}
			}
		}
		ops[i].Body = real
	}
	e.t.Logf("learned the body of %d operations from the server", n)
}

// disruptive operations would end the session or the organization that a sweep works with.
func disruptive(o operation) bool {
	return o.Path == "/auth/logout" || strings.HasPrefix(o.Path, "/me/sessions") || strings.HasPrefix(o.Path, "/auth/password") ||
		strings.HasPrefix(o.Path, "/auth/second-factor") || strings.HasPrefix(o.Path, "/orgs/{org}/members/{user_id}")
}

// schemaOf describes a Go type the way the OpenAPI document would.
func schemaOf(t reflect.Type, depth int) map[string]any {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t == reflect.TypeOf(time.Time{}) {
		return map[string]any{"type": "string", "example": "2027-06-01T00:00:00Z"}
	}
	if depth > 5 || t == reflect.TypeOf(json.RawMessage{}) {
		return map[string]any{"type": "object"}
	}
	switch t.Kind() {
	case reflect.Bool:
		return map[string]any{"type": "boolean"}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64, reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Float32, reflect.Float64:
		return map[string]any{"type": "integer"}
	case reflect.String:
		return map[string]any{"type": "string"}
	case reflect.Slice, reflect.Array:
		return map[string]any{"type": "array", "items": schemaOf(t.Elem(), depth+1)}
	case reflect.Struct:
		props := map[string]any{}
		for i := range t.NumField() {
			f := t.Field(i)
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if f.Anonymous && name == "" {
				if in, ok := schemaOf(f.Type, depth)["properties"].(map[string]any); ok {
					for k, v := range in {
						props[k] = v
					}
				}
				continue
			}
			if !f.IsExported() || name == "-" {
				continue
			}
			if name == "" {
				name = f.Name
			}
			props[name] = schemaOf(f.Type, depth+1)
		}
		return map[string]any{"type": "object", "properties": props}
	}
	return map[string]any{"type": "object"}
}

type answer struct {
	Status int
	Body   string
	Header http.Header
}

var sweepClient = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	Transport: &http.Transport{MaxIdleConnsPerHost: 16}}

// call never fails the test on a status; the sweeps judge the answer themselves. An event stream
// is read no further than its headers.
func (e *env) call(method, path, token, contentType string, body []byte) (answer, error) {
	req, err := http.NewRequest(method, e.ts.URL+path, bytes.NewReader(body))
	if err != nil {
		return answer{}, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if contentType == "" {
		contentType = "application/json"
	}
	req.Header.Set("Content-Type", contentType)
	resp, err := sweepClient.Do(req)
	if err != nil {
		return answer{}, err
	}
	defer resp.Body.Close()
	a := answer{Status: resp.StatusCode, Header: resp.Header}
	if !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		a.Body = string(b)
	}
	return a, nil
}

// each runs f for every item on a few goroutines and collects what it complains about.
func each[T any](t *testing.T, items []T, f func(T) []string) {
	t.Helper()
	var mu sync.Mutex
	var bad []string
	var wg sync.WaitGroup
	ch := make(chan T)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for it := range ch {
				if p := f(it); len(p) > 0 {
					mu.Lock()
					bad = append(bad, p...)
					mu.Unlock()
				}
			}
		}()
	}
	for _, it := range items {
		ch <- it
	}
	close(ch)
	wg.Wait()
	if len(bad) > 0 {
		sort.Strings(bad)
		t.Errorf("%d problems:\n  %s", len(bad), strings.Join(bad, "\n  "))
	}
}

func clip(s string) string {
	if len(s) > 220 {
		s = s[:220] + "..."
	}
	return strings.TrimSpace(s)
}

func TestEveryOperationNeedsALogin(t *testing.T) {
	e := setup(t)
	each(t, operations(t), func(o operation) (bad []string) {
		if o.Public {
			return nil
		}
		for name, tok := range map[string]string{"no token": "", "a forged token": "aes_" + strings.Repeat("A", 43), "the worker token": workerTok} {
			a, err := e.call(o.Method, o.at("acme", uuid.NewString()), tok, "", []byte("{}"))
			if err != nil || a.Status != 401 {
				bad = append(bad, fmt.Sprintf("%s with %s: %d %s %v", o, name, a.Status, clip(a.Body), err))
			}
		}
		return bad
	})
	// A person's session opens nothing on the worker API.
	tok := e.login(adminEmail, adminPass)
	for _, p := range []string{"claim", "runnable", "jobs/" + uuid.NewString() + "/heartbeat", "jobs/" + uuid.NewString() + "/credentials", "jobs/" + uuid.NewString() + "/complete"} {
		for _, tk := range []string{tok, "", workerTok + "x"} {
			e.raw("POST", "/worker/v1/"+p, tk, []byte("{}"), map[string]string{"X-Aether-Worker-ID": "intruder"}, 401)
		}
	}
}

func TestEveryOperationChecksItsPermission(t *testing.T) {
	e := setup(t)
	admin := e.login(adminEmail, adminPass)
	e.do("POST", "/api/v1/orgs/acme/members", admin, map[string]any{"email": "viewer@example.test", "display_name": "V", "role": "viewer", "password": "viewer-long-password"}, 201)
	e.do("POST", "/api/v1/orgs/acme/members", admin, map[string]any{"email": "out@example.test", "display_name": "O", "role": "viewer", "password": "outsider-long-password"}, 201)
	out := e.login("out@example.test", "outsider-long-password")
	e.do("POST", "/api/v1/orgs", out, map[string]any{"slug": "outco", "name": "Out"}, 201)
	e.do("DELETE", "/api/v1/orgs/acme/members/"+memberIDIn(e, admin, "acme", "out@example.test"), admin, nil, 0)
	out = e.login("out@example.test", "outsider-long-password")
	viewer := e.login("viewer@example.test", "viewer-long-password")
	readTok := e.do("POST", "/api/v1/orgs/acme/tokens", admin, map[string]any{"name": "ro", "scopes": []string{"read"}}, 201)["token"].(string)

	each(t, operations(t), func(o operation) (bad []string) {
		if o.Public {
			return nil
		}
		try := func(who, tok string, want ...int) {
			a, err := e.call(o.Method, o.at("acme", uuid.NewString()), tok, "", []byte("{}"))
			if err == nil && a.Status == 400 {
				// Some operations look at the request before the permission. Ask again so that the
				// request itself is in order, and only the permission can stop it.
				a, err = e.call(o.Method, o.wellFormed("acme"), tok, "", o.plausible())
			}
			if err != nil || !slices.Contains(want, a.Status) {
				bad = append(bad, fmt.Sprintf("%s (%s) as %s: %d, want %v: %s %v", o, o.Perm, who, a.Status, want, clip(a.Body), err))
			}
		}
		if strings.HasPrefix(o.Path, "/orgs/{org}") {
			try("an outsider", out, 404)
		}
		if strings.HasPrefix(o.Path, "/platform/") || o.Perm == "platform admin" {
			try("a viewer", viewer, 403, 404)
			try("an organization's owner", out, 403, 404)
			return bad
		}
		if !slices.Contains(authz.AllPermissions, o.Perm) {
			return bad
		}
		if !slices.Contains(authz.Roles["viewer"], o.Perm) {
			try("a viewer", viewer, 403)
		}
		if !strings.HasSuffix(o.Perm, ":read") {
			try("a read-only token", readTok, 403)
		}
		return bad
	})
}

// typical values of fields that have a form of their own.
var typical = map[string]string{"id": "sweep", "severity": "sev3", "repo": "acme/app", "repository": "acme/app", "reason": "a reason that is long enough",
	"password": "sweep-long-password", "scope": "read", "role": "viewer", "environment": "development", "env_type": "development", "from_type": "test", "to_type": "staging",
	"classification": "internal", "sha": strings.Repeat("a1", 20), "commit": strings.Repeat("a1", 20), "digest": "sha256:" + strings.Repeat("a1", 32),
	"trace_id": strings.Repeat("a1", 16), "deadline": "2027-06-01", "date": "2027-06-01", "currency": "USD", "secret_ref": "local:s", "sql": "SELECT 1", "provider": "simulated",
	"deployment": "search", "host": "db.example.test", "language": "go", "protocol": "ssh", "path": "docs/a.md"}

var mustBe = regexp.MustCompile(`([a-z_]+) must be (?:either |one of )?"?([a-z0-9][a-z0-9_-]*)"?(,| or |$)`)

// mend corrects the field that a refusal names, when it says what the field may be.
func mend(body any, refusal string) bool {
	m := mustBe.FindStringSubmatch(refusal)
	if m == nil {
		return false
	}
	changed := false
	switch x := body.(type) {
	case map[string]any:
		for k, v := range x {
			if s, ok := v.(string); ok && k == m[1] && s != m[2] {
				x[k], changed = m[2], true
			} else if !ok && mend(v, refusal) {
				changed = true
			}
		}
	case []any:
		for _, v := range x {
			changed = mend(v, refusal) || changed
		}
	}
	return changed
}

// fill calls an operation with a body made from its schema, and corrects it a few times when the
// answer says what was wrong. It returns the last body and answer.
func (e *env) fill(o operation, org, tok string, ids func(string) string) ([]byte, answer) {
	e.t.Helper()
	body := sample(o.Body, "", ids)
	for i := 0; ; i++ {
		b, _ := json.Marshal(body)
		a, err := e.call(o.Method, o.at(org, ""), tok, "", b)
		if err != nil {
			e.t.Fatal(err)
		}
		var msg struct {
			Error struct{ Message string }
		}
		_ = json.Unmarshal([]byte(a.Body), &msg)
		if a.Status != 400 || i == 6 || !mend(body, msg.Error.Message) {
			return b, a
		}
	}
}

// bare leaves out the fields that only refer to other things or have no known form.
func (o operation) bare() operation {
	props, _ := o.Body["properties"].(map[string]any)
	keep := map[string]any{}
	for k, v := range props {
		p, _ := v.(map[string]any)
		_, form := typical[k]
		if k == "name" || k == "title" || k == "slug" || k == "connection_id" || k == "source_connection_id" || k == "target_connection_id" || form || p["enum"] != nil || p["type"] == "integer" {
			keep[k] = v
		}
	}
	o.Body = map[string]any{"type": "object", "properties": keep}
	return o
}

// sample makes a body that fits the schema; ids fills fields that name another record.
func sample(s map[string]any, name string, ids func(field string) string) any {
	if en, ok := s["enum"].([]any); ok && len(en) > 0 {
		return en[0]
	}
	if ex, ok := s["example"]; ok {
		return ex
	}
	if ds, ok := s["default"]; ok {
		return ds
	}
	typ, _ := s["type"].(string)
	switch typ {
	case "integer", "number":
		return 1
	case "boolean":
		return false
	case "array":
		it, _ := s["items"].(map[string]any)
		return []any{sample(it, strings.TrimSuffix(name, "s"), ids)}
	case "object":
		out := map[string]any{}
		props, _ := s["properties"].(map[string]any)
		for k, v := range props {
			if p, ok := v.(map[string]any); ok {
				out[k] = sample(p, k, ids)
			}
		}
		return out
	}
	if v, ok := typical[name]; ok {
		return v
	}
	switch {
	case strings.HasSuffix(name, "_id"):
		return ids(name)
	case strings.Contains(name, "email"):
		return "someone@example.test"
	case strings.HasSuffix(name, "_date"):
		return "2027-06-01"
	case strings.HasSuffix(name, "_at") || name == "starts" || name == "ends" || name == "from" || name == "to" || name == "until":
		return "2027-06-01T00:00:00Z"
	case strings.Contains(name, "url"):
		return "https://example.test/x"
	}
	return "sweep"
}

// fixtures is what the sweep's two organizations start with: records that many others refer to.
func fixtures(e *env, tok, org string) {
	o := "/api/v1/orgs/" + org
	e.do("POST", o+"/connections", tok, map[string]any{"name": "sim", "provider": "simulated", "discover": true}, 201)
	e.do("POST", o+"/secrets", tok, map[string]any{"name": "s", "value": "tenant-secret-value"}, 201)
	e.do("POST", o+"/projects", tok, map[string]any{"slug": "p1", "name": "P1"}, 201)
	for range 40 {
		if did, err := e.w.Once(e.ctx); err != nil {
			e.t.Fatal(err)
		} else if !did {
			break
		}
	}
	conn := e.do("GET", o+"/connections", tok, nil, 200)["items"].([]any)[0].(map[string]any)["id"].(string)
	e.do("POST", o+"/changes", tok, map[string]any{"connection_id": conn, "operation": "simulated.scale_deployment", "environment": "development", "params": map[string]any{"deployment": "search", "replicas": 3}}, 201)
	e.do("POST", o+"/incidents", tok, map[string]any{"title": "i", "severity": "sev3"}, 201)
	// Records that others need first.
	me := e.do("GET", "/api/v1/me", tok, nil, 200)["user"].(map[string]any)["id"].(string)
	sec := map[string]any{"name": "ref", "value": "tenant-secret-value"}
	ref := e.do("POST", o+"/secrets", tok, sec, 201)["ref"].(string)
	for _, n := range []string{"dav-a", "dav-b"} {
		e.do("POST", o+"/connections", tok, map[string]any{"name": n, "provider": "webdav", "config": map[string]any{"url": "http://127.0.0.1:9/", "user": "u", "allow_http": true}, "secret_ref": ref}, 201)
	}
	for _, n := range []string{"pg-a", "pg-b"} {
		e.do("POST", o+"/connections", tok, map[string]any{"name": n, "provider": "postgresql", "secret_ref": ref, "config": map[string]any{"host": "127.0.0.1", "port": 9, "user": "u", "database": "d"}}, 201)
	}
	svc := e.do("POST", o+"/ops/services", tok, map[string]any{"name": "svc", "title": "Svc", "tier": 2, "owner_id": me}, 201)["service"].(map[string]any)["id"]
	e.do("POST", o+"/oncall/schedules", tok, map[string]any{"name": "primary", "rotation_hours": 24, "participants": []string{me}, "handoff_at": "2026-12-01T00:00:00Z"}, 201)
	e.do("POST", o+"/runbooks", tok, map[string]any{"name": "rb", "title": "Runbook", "service_id": svc, "steps": []map[string]any{{"title": "one"}}}, 201)
	e.do("POST", o+"/knowledge", tok, map[string]any{"slug": "k1", "title": "K", "kind": "doc", "body": "text"}, 201)
}

type record struct{ Table, ID string }

// records lists one organization's rows of every tenant table that has a uuid id: n per table.
func records(e *env, orgID string, n int) (out []record) {
	e.t.Helper()
	err := e.srv.DB.System(e.ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(e.ctx, `SELECT c.table_name FROM information_schema.columns c JOIN information_schema.columns t
			ON t.table_schema=c.table_schema AND t.table_name=c.table_name AND t.column_name='tenant_id'
			JOIN information_schema.tables b ON b.table_schema=c.table_schema AND b.table_name=c.table_name AND b.table_type='BASE TABLE'
			WHERE c.table_schema='public' AND c.column_name='id' AND c.data_type='uuid' ORDER BY 1`)
		if err != nil {
			return err
		}
		tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		for _, tb := range tables {
			rows, err := tx.Query(e.ctx, `SELECT id::text FROM `+pgx.Identifier{tb}.Sanitize()+` WHERE tenant_id::text=$1 LIMIT $2`, orgID, n)
			if err != nil {
				return err
			}
			ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				return err
			}
			for _, id := range ids {
				out = append(out, record{tb, id})
			}
		}
		return nil
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return out
}

// contents is every row of an organization, per table, as text.
func contents(e *env, orgID string) map[string]string {
	e.t.Helper()
	out := map[string]string{}
	err := e.srv.DB.System(e.ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(e.ctx, `SELECT c.table_name FROM information_schema.columns c JOIN information_schema.tables b USING (table_schema, table_name)
			WHERE c.table_schema='public' AND c.column_name='tenant_id' AND b.table_type='BASE TABLE' ORDER BY 1`)
		if err != nil {
			return err
		}
		tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		for _, tb := range tables {
			var s string
			if err := tx.QueryRow(e.ctx, `SELECT COALESCE(string_agg(row_to_json(x)::text, E'\n' ORDER BY row_to_json(x)::text),'') FROM `+pgx.Identifier{tb}.Sanitize()+` x WHERE tenant_id::text=$1`, orgID).Scan(&s); err != nil {
				return fmt.Errorf("%s: %w", tb, err)
			}
			out[tb] = s
		}
		return nil
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return out
}

func TestNoOperationReachesAnotherOrganization(t *testing.T) {
	e := setup(t)
	admin := e.login(adminEmail, adminPass)
	e.do("POST", "/api/v1/orgs/acme/members", admin, map[string]any{"email": "eve@example.test", "display_name": "E", "role": "viewer", "password": "eve-long-password-1"}, 201)
	eve := e.login("eve@example.test", "eve-long-password-1")
	e.do("POST", "/api/v1/orgs", eve, map[string]any{"slug": "evil", "name": "Evil"}, 201)
	e.do("DELETE", "/api/v1/orgs/acme/members/"+memberIDIn(e, admin, "acme", "eve@example.test"), admin, nil, 0)
	eve = e.login("eve@example.test", "eve-long-password-1")
	orgID := func(tok, slug string) string {
		return e.do("GET", "/api/v1/orgs/"+slug, tok, nil, 200)["org"].(map[string]any)["id"].(string)
	}
	acme, evil := orgID(admin, "acme"), orgID(eve, "evil")
	fixtures(e, admin, "acme")
	fixtures(e, eve, "evil")

	// Fill the victim: its owner calls every creating operation with a body made from the schema.
	var ops []operation
	for _, o := range operations(t) {
		if strings.HasPrefix(o.Path, "/orgs/{org}/") && !o.Public && !disruptive(o) {
			ops = append(ops, o)
		}
	}
	byField := func(recs []record) func(string) string {
		return func(field string) string {
			base := strings.TrimSuffix(field, "_id")
			for _, r := range recs {
				if r.Table == base+"s" || strings.HasSuffix(r.Table, "_"+base+"s") || r.Table == strings.TrimSuffix(base, "y")+"ies" {
					return r.ID
				}
			}
			return recs[0].ID
		}
	}
	e.learnBodies(ops, admin, "acme", records(e, acme, 1)[0].ID)
	for range 3 {
		ids := byField(records(e, acme, 1))
		for _, o := range ops {
			if o.Method == "POST" && o.Body != nil && strings.Count(o.Path, "{") == 1 {
				b, a := e.fill(o, "acme", admin, ids)
				if a.Status >= 400 { // optional fields that do not fit together: try the plain ones alone
					b, a = e.fill(o.bare(), "acme", admin, ids)
				}
				if os.Getenv("SWEEP_DEBUG") != "" && a.Status >= 300 {
					t.Logf("fill %s: %d %s <- %s", o, a.Status, a.Body, clip(string(b)))
				}
			}
		}
	}
	victims := records(e, acme, 2)
	tables := map[string]bool{}
	for _, v := range victims {
		tables[v.Table] = true
	}
	t.Logf("the victim has records in %d tables; %d ids are tried in %d operations", len(tables), len(victims), len(ops))
	if len(tables) < 40 {
		t.Fatalf("the victim has records in only %d tables: the sweep would prove little", len(tables))
	}
	before := contents(e, acme)

	// Every path with an id, with every foreign id; then every body, with foreign ids in its fields.
	type attempt struct {
		o    operation
		id   string
		from string
		body []byte
	}
	foreign := byField(victims)
	var tries []attempt
	for _, o := range ops {
		body := []byte("{}")
		if o.Body != nil {
			body, _ = json.Marshal(sample(o.Body, "", foreign))
		}
		if strings.Count(o.Path, "{") == 1 {
			tries = append(tries, attempt{o, "", "", body})
			continue
		}
		for _, v := range victims {
			tries = append(tries, attempt{o, v.ID, v.Table, body})
		}
	}
	// A body that works for the attacker with the attacker's own records, and then the same with one
	// field at a time naming the victim's record: nothing else can be the reason for a refusal.
	serial, worked := 0, 0
	for range 2 {
		own := byField(records(e, evil, 1))
		for _, o := range ops {
			if o.Method != "POST" || o.Body == nil || strings.Count(o.Path, "{") != 1 {
				continue
			}
			b, a := e.fill(o, "evil", eve, own)
			if a.Status >= 400 && a.Status != 409 {
				b, a = e.fill(o.bare(), "evil", eve, own)
			}
			if a.Status >= 300 && a.Status != 409 {
				continue
			}
			worked++
			for _, swap := range swaps(b, foreign) {
				serial++
				tries = append(tries, attempt{o, "", "one field (" + swap.field + ")", rename(swap.body, serial)})
			}
		}
	}
	t.Logf("%d creating operations work for the attacker; %d bodies name one record of the victim", worked, serial)
	secret := regexp.MustCompile(`tenant-secret-value`)
	each(t, tries, func(a attempt) (bad []string) {
		r, err := e.call(a.o.Method, a.o.at("evil", a.id), eve, "", a.body)
		if err != nil {
			return []string{fmt.Sprintf("%s: %v", a.o, err)}
		}
		if r.Status >= 500 {
			bad = append(bad, fmt.Sprintf("%s with an id of %s: %d %s", a.o, a.from, r.Status, clip(r.Body)))
		}
		if strings.Contains(r.Body, acme) || secret.MatchString(r.Body) {
			bad = append(bad, fmt.Sprintf("%s with an id of %s shows the other organization's data: %d %s", a.o, a.from, r.Status, clip(r.Body)))
		}
		return bad
	})

	// The victim's records are as they were.
	after := contents(e, acme)
	for tb, was := range before {
		if after[tb] != was {
			t.Errorf("%s: the other organization's rows changed:\n  before %s\n  after  %s", tb, clip(firstDiff(was, after[tb])), clip(firstDiff(after[tb], was)))
		}
	}
	// The attacker's own records do not refer to the victim's. Free text and audit entries may
	// repeat an id that was typed in; a column that names a record may not.
	refs := regexp.MustCompile(`"([a-z_]+)":"([0-9a-f-]{36})"`)
	known, uuidCols := map[string]string{}, map[string]bool{}
	if err := e.srv.DB.System(e.ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(e.ctx, `SELECT table_name||'.'||column_name FROM information_schema.columns WHERE table_schema='public' AND data_type='uuid'`)
		if err != nil {
			return err
		}
		cols, err := pgx.CollectRows(rows, pgx.RowTo[string])
		for _, c := range cols {
			uuidCols[c] = true
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, v := range victims {
		known[v.ID] = v.Table
	}
	for tb, rows := range contents(e, evil) {
		if tb == "audit_log" || tb == "audit_entries" {
			continue
		}
		seen := map[string]bool{}
		for _, m := range refs.FindAllStringSubmatch(rows, -1) {
			if !uuidCols[tb+"."+m[1]] {
				continue // text that the attacker typed in, such as an advisory's name
			}
			if from, ok := known[m[2]]; ok && !seen[m[1]] {
				seen[m[1]] = true
				t.Errorf("%s.%s of the attacker names a record of the other organization (%s)", tb, m[1], from)
			}
		}
	}
}

type swapped struct {
	field string
	body  []byte
}

// swaps returns copies of a JSON body in which one uuid at a time is replaced by the foreign
// record that its field name suggests.
func swaps(b []byte, foreign func(string) string) (out []swapped) {
	idField := regexp.MustCompile(`"([a-z_]+)":(\[?)"[0-9a-f]{8}-[0-9a-f-]{27}"`)
	for _, m := range idField.FindAllSubmatchIndex(b, -1) {
		field := string(b[m[2]:m[3]])
		id := foreign(strings.TrimSuffix(field, "s"))
		end := m[1]
		c := append([]byte{}, b[:end-37]...)
		c = append(append(c, id...), b[end-1:]...)
		out = append(out, swapped{field, c})
	}
	return out
}

// rename gives a body names that nothing has used yet, so that it is not refused as a duplicate.
func rename(b []byte, n int) []byte {
	for _, k := range []string{"name", "slug", "title"} {
		b = regexp.MustCompile(`"`+k+`":"([a-z]+)[a-z0-9-]*"`).ReplaceAll(b, []byte(fmt.Sprintf(`"%s":"${1}-%d"`, k, n)))
	}
	return b
}

// firstDiff returns the first line of a that b does not have.
func firstDiff(a, b string) string {
	have := map[string]bool{}
	for _, l := range strings.Split(b, "\n") {
		have[l] = true
	}
	for _, l := range strings.Split(a, "\n") {
		if !have[l] {
			return l
		}
	}
	return "(nothing)"
}

func TestHostileInputIsRefusedCleanly(t *testing.T) {
	e := setup(t)
	admin := e.login(adminEmail, adminPass)
	e.do("POST", "/api/v1/orgs/acme/members", admin, map[string]any{"email": "own@example.test", "display_name": "O", "role": "viewer", "password": "owner-long-password"}, 201)
	own := e.login("own@example.test", "owner-long-password")
	e.do("POST", "/api/v1/orgs", own, map[string]any{"slug": "target", "name": "Target"}, 201)
	fixtures(e, own, "target")
	org := e.do("GET", "/api/v1/orgs/target", own, nil, 200)["org"].(map[string]any)["id"].(string)
	recs := records(e, org, 1)
	conn := ""
	for _, r := range recs {
		if r.Table == "connections" {
			conn = r.ID
		}
	}

	nasty := []string{"'; DROP TABLE users; --", "\x00", "../../../../etc/passwd", "<script>alert(1)</script>", "\u202e\U0001F4A9", strings.Repeat("A", 70000), "-1", "%s%n", "\\", "${jndi:ldap://127.0.0.1/a}"}
	fill := func(s map[string]any, v any) []byte {
		props, _ := s["properties"].(map[string]any)
		out := map[string]any{}
		for k := range props {
			out[k] = v
		}
		b, _ := json.Marshal(out)
		return b
	}
	leak := regexp.MustCompile(`(?i)SQLSTATE|pgx|relation "|syntax error at or near|goroutine \d+|runtime error|/internal/[a-z]+/[a-z_]+\.go`)
	ops := operations(t)
	e.learnBodies(ops, own, "target", conn)
	each(t, ops, func(o operation) (bad []string) {
		if disruptive(o) {
			return nil
		}
		check := func(what, path string, body []byte) {
			a, err := e.call(o.Method, path, own, "", body)
			if err != nil {
				bad = append(bad, fmt.Sprintf("%s, %s: %v", o, what, err))
				return
			}
			if a.Status >= 500 {
				bad = append(bad, fmt.Sprintf("%s, %s: %d %s", o, what, a.Status, clip(a.Body)))
			} else if a.Status >= 400 && leak.MatchString(a.Body) {
				bad = append(bad, fmt.Sprintf("%s, %s shows internals: %d %s", o, what, a.Status, clip(a.Body)))
			}
		}
		id := conn
		if strings.Count(o.Path, "{") > strings.Count(o.Path, "{org}") {
			for _, n := range nasty[:5] {
				check("id "+clip(fmt.Sprintf("%q", n)), o.at("target", n), []byte("{}"))
			}
		}
		if o.Method == "GET" {
			for _, q := range []string{"limit=-1", "limit=99999999999999999999", "limit=abc", "before=%00", "before=x%27--", "after=%FF", "q=%27%20OR%201%3D1--", "status=%00", "type=%00", "as_of=never", "cursor=AAAA", "from=x&to=y", "id=%00", "connection_id=x"} {
				check("query "+q, o.at("target", id)+"?"+q, nil)
			}
			return bad
		}
		for _, b := range []string{"", "null", "[]", `"x"`, "1e999", "{", `{"a":`, strings.Repeat(`{"a":`, 20000), "\xff\xfe"} {
			check("body "+clip(fmt.Sprintf("%q", b)), o.at("target", id), []byte(b))
		}
		if o.Body != nil {
			for _, n := range nasty {
				check("fields "+clip(fmt.Sprintf("%.30q", n)), o.at("target", id), fill(o.Body, n))
				// The same in the one place at a time where the rest of the body is plausible.
				body, _ := sample(o.Body, "", func(string) string { return conn }).(map[string]any)
				for k, v := range body {
					if _, ok := v.(string); !ok || len(n) > 1000 {
						continue
					}
					c := map[string]any{}
					for kk, vv := range body {
						c[kk] = vv
					}
					c[k] = n
					b, _ := json.Marshal(c)
					check(fmt.Sprintf("%s=%.30q", k, n), o.at("target", id), b)
				}
			}
			for _, v := range []any{-1, 1e30, true, []any{}, map[string]any{"a": []any{nil}}, nil} {
				check(fmt.Sprintf("fields %v", v), o.at("target", id), fill(o.Body, v))
			}
			body, _ := sample(o.Body, "", func(string) string { return conn }).(map[string]any)
			for k, v := range body {
				if _, num := v.(int); num {
					for _, n := range []float64{-1, 0, 2147483648, 9007199254740993} {
						body[k] = n
						b, _ := json.Marshal(body)
						check(fmt.Sprintf("%s=%v", k, n), o.at("target", id), b)
					}
					body[k] = v
				}
			}
		}
		return bad
	})
	if a, _ := e.call("GET", "/api/v1/orgs/target", own, "", nil); a.Status != 200 {
		t.Fatalf("the organization is gone after the sweep: %d %s", a.Status, a.Body)
	}
}
