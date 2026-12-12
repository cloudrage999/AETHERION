package api_test

// Organization quotas end to end (CAP-FIN-005): only platform administrators set them;
// members see limits and usage; connections, secrets and backup storage stop at their limit
// with quota_exceeded; a concurrent-jobs limit of zero holds the organization's jobs in the
// queue until it is raised; removing a limit lifts it.

import (
	"strings"
	"testing"
)

func TestOrgQuotas(t *testing.T) {
	e := setup(t)
	prepareTarget(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	q := "/api/v1/platform/orgs/acme/quotas"
	e.do("POST", o+"/members", tok, map[string]any{"email": "owner@example.test", "display_name": "Owner", "role": "admin", "password": "owner-long-password"}, 201)
	owner := e.login("owner@example.test", "owner-long-password")

	// An organization administrator cannot set its own quotas.
	e.do("PUT", q, owner, map[string]any{"limits": map[string]any{"connections": 100}}, 403)
	e.do("PUT", q, tok, map[string]any{"limits": map[string]any{"cpus": 1}}, 400)
	e.do("PUT", q, tok, map[string]any{"limits": map[string]any{"secrets": -1}}, 400)
	e.do("PUT", "/api/v1/platform/orgs/nope/quotas", tok, map[string]any{"limits": map[string]any{"secrets": 1}}, 404)

	host, user, pass, dbname := targetDSN()
	cfg := map[string]any{"host": host, "user": user, "database": dbname, "sslmode": "disable", "discover_all_databases": false}
	ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": "pg", "value": pass}, 201)["ref"].(string)
	conn := e.do("POST", o+"/connections", tok, map[string]any{"name": "target", "provider": "postgresql", "secret_ref": ref, "config": cfg}, 201)["connection"].(map[string]any)["id"].(string)

	e.do("PUT", q, tok, map[string]any{"limits": map[string]any{"connections": 1, "secrets": 2}}, 200)
	items := e.do("GET", o+"/quotas", owner, nil, 200)["items"].([]any)
	usage := map[string][2]any{}
	for _, it := range items {
		m := it.(map[string]any)
		usage[m["kind"].(string)] = [2]any{m["limit"], m["usage"]}
	}
	if usage["connections"] != [2]any{float64(1), float64(1)} || usage["secrets"] != [2]any{float64(2), float64(1)} || usage["workspaces"][0] != nil {
		t.Fatalf("quotas: %v", usage)
	}

	// Connections and secrets stop at the limit; replacing an existing secret is not new usage.
	r := e.do("POST", o+"/connections", tok, map[string]any{"name": "second", "provider": "postgresql", "secret_ref": ref, "config": cfg}, 409)
	if !strings.Contains(marshal(r), "quota_exceeded") || !strings.Contains(marshal(r), "connections limit is 1") {
		t.Fatalf("connection quota: %v", r)
	}
	e.do("POST", o+"/secrets", tok, map[string]any{"name": "two", "value": "x"}, 201)
	e.do("POST", o+"/secrets", tok, map[string]any{"name": "three", "value": "x"}, 409)
	e.do("POST", o+"/secrets", tok, map[string]any{"name": "two", "value": "replaced"}, 201)

	// Concurrent jobs: zero holds work in the queue, for this organization only.
	e.do("PUT", q, tok, map[string]any{"limits": map[string]any{"concurrent_jobs": 0}}, 200)
	e.do("POST", o+"/connections/"+conn+"/discover", tok, nil, 0)
	for i := 0; i < 3; i++ {
		if got, err := e.w.Once(e.ctx); err != nil || got {
			t.Fatalf("a job ran under a zero concurrency quota: %v %v", got, err)
		}
	}
	e.do("PUT", q, tok, map[string]any{"limits": map[string]any{"concurrent_jobs": nil}}, 200)
	e.drive(func() bool {
		return e.do("GET", o+"/connections/"+conn, tok, nil, 200)["connection"].(map[string]any)["status"] == "connected"
	})

	// Backup storage: an artifact that does not fit fails the backup with the quota reason.
	e.do("PUT", q, tok, map[string]any{"limits": map[string]any{"backup_storage_bytes": 64}}, 200)
	pid := e.do("POST", o+"/backup-policies", tok, map[string]any{"name": "shop", "connection_id": conn, "schemas": []string{"shop"}}, 201)["policy"].(map[string]any)["id"].(string)
	if started, _, err := e.srv.Backups.Tick(e.ctx); err != nil || started != 1 {
		t.Fatalf("tick: %d %v", started, err)
	}
	bid := e.do("GET", o+"/backups?policy_id="+pid, tok, nil, 200)["items"].([]any)[0].(map[string]any)["id"].(string)
	var b map[string]any
	e.drive(func() bool {
		b = e.do("GET", o+"/backups/"+bid, tok, nil, 200)["backup"].(map[string]any)
		return b["status"] != "running"
	})
	if b["status"] != "failed" || !strings.Contains(marshal(b), "backup_storage_bytes") {
		t.Fatalf("backup over quota: %v", b)
	}

	// Lifting a limit restores normal behaviour, and every change is audited.
	e.do("PUT", q, tok, map[string]any{"limits": map[string]any{"connections": nil}}, 200)
	e.do("POST", o+"/connections", tok, map[string]any{"name": "second", "provider": "postgresql", "secret_ref": ref, "config": cfg}, 201)
	if a := marshal(e.do("GET", o+"/audit?action=quota.set", tok, nil, 200)); strings.Count(a, "quota.set") < 4 {
		t.Fatalf("quota changes not audited: %s", a)
	}
}
