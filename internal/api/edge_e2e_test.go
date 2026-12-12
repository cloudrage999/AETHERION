package api_test

// Edge agents for hybrid and restricted networks end to end (CAP-KRN-003): an organization
// administrator enrolls an edge agent for a site; the agent holds a workload certificate and
// only ever connects out to the control plane. A connection pinned to the site is discovered
// by that agent alone: central workers never claim its jobs (so its credential never leaves
// the site's agent), a token-authenticated worker cannot pose as the agent, the agent never
// claims central or other organizations' work, a job spanning two sites is refused, and the
// organization can list and revoke only its own agents.

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http/httptest"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/jobs"
	"github.com/aetherion/aetherion/internal/workflow"
)

func TestEdgeAgents(t *testing.T) {
	e := setup(t)
	prepareTarget(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	m := func(v any) map[string]any { return v.(map[string]any) }

	pool, err := e.srv.Workload.Pool(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	tts := httptest.NewUnstartedServer(e.srv.Handler())
	tts.TLS = &tls.Config{ClientCAs: pool, ClientAuth: tls.VerifyClientCertIfGiven}
	tts.StartTLS()
	t.Cleanup(tts.Close)
	cas := x509.NewCertPool()
	cas.AddCert(tts.Certificate())
	e.srv.Cfg.WorkerAuth = "mtls+token" // central workers keep the shared token
	t.Cleanup(func() { e.srv.Cfg.WorkerAuth = "" })

	// ---- enrollment: organization admins, valid sites, no taking over worker ids ----
	e.do("POST", o+"/members", tok, map[string]any{"email": "viewer@example.test", "display_name": "V", "role": "viewer", "password": "viewer-long-password"}, 201)
	vtok := e.login("viewer@example.test", "viewer-long-password")
	e.do("POST", o+"/edge-agents/enrollments", vtok, map[string]any{"worker_id": "edge-plant-7", "site": "plant-7"}, 403)
	e.do("POST", o+"/edge-agents/enrollments", tok, map[string]any{"worker_id": "edge-plant-7", "site": "Plant 7"}, 400)
	central := e.do("POST", "/api/v1/platform/workers/enrollments", tok, map[string]any{"worker_id": "w-central"}, 201)["enrollment"].(map[string]any)["token"].(string)
	if err := newIdentityWorker(t, tts.URL, "w-central", central, cas).EnsureIdentity(e.ctx); err != nil {
		t.Fatal(err)
	}
	e.do("POST", o+"/edge-agents/enrollments", tok, map[string]any{"worker_id": "w-central", "site": "plant-7"}, 409)
	enr := m(e.do("POST", o+"/edge-agents/enrollments", tok, map[string]any{"worker_id": "edge-plant-7", "site": "plant-7"}, 201)["enrollment"])
	edge := newIdentityWorker(t, tts.URL, "edge-plant-7", enr["token"].(string), cas)
	if err := edge.EnsureIdentity(e.ctx); err != nil {
		t.Fatal(err)
	}
	agents := e.do("GET", o+"/edge-agents", tok, nil, 200)["items"].([]any)
	if len(agents) != 1 || m(agents[0])["id"] != "edge-plant-7" || m(agents[0])["site"] != "plant-7" {
		t.Fatalf("edge agents: %v", agents)
	}

	// Another organization cannot see, re-enroll or revoke it.
	e.do("POST", o+"/members", tok, map[string]any{"email": "bob@example.test", "display_name": "Bob", "role": "viewer", "password": "bob-long-password"}, 201)
	btok := e.login("bob@example.test", "bob-long-password")
	e.do("POST", "/api/v1/orgs", btok, map[string]any{"slug": "bobco", "name": "Bob Co"}, 201)
	if n := len(e.do("GET", "/api/v1/orgs/bobco/edge-agents", btok, nil, 200)["items"].([]any)); n != 0 {
		t.Fatalf("bobco sees %d edge agents", n)
	}
	e.do("POST", "/api/v1/orgs/bobco/edge-agents/enrollments", btok, map[string]any{"worker_id": "edge-plant-7", "site": "plant-7"}, 409)
	e.do("POST", "/api/v1/orgs/bobco/edge-agents/edge-plant-7/revoke", btok, nil, 404)

	// ---- a pinned connection is discovered by the site's agent only ----
	host, user, pass, dbname := targetDSN()
	ref := e.do("POST", o+"/secrets", tok, map[string]any{"name": "pg", "value": pass}, 201)["ref"].(string)
	cfg := map[string]any{"host": host, "user": user, "database": dbname, "sslmode": "disable", "discover_all_databases": false}
	e.do("POST", o+"/connections", tok, map[string]any{"name": "bad", "provider": "postgresql", "secret_ref": ref, "config": cfg, "site": "Plant_7"}, 400)
	conn := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "plant-db", "provider": "postgresql", "discover": true, "secret_ref": ref, "config": cfg, "site": "plant-7"}, 201)["connection"])
	if conn["site"] != "plant-7" {
		t.Fatalf("connection site: %v", conn)
	}
	cid := conn["id"].(string)
	for range 3 {
		if got, err := e.w.Once(e.ctx); err != nil || got {
			t.Fatalf("a central worker claimed site work: %v %v", got, err)
		}
	}
	// A token worker presenting the agent's id is still a central worker.
	if code := post(t, tlsClient(t, cas, nil, nil), tts.URL+"/worker/v1/claim", "edge-plant-7", workerTok, map[string]any{"pools": []string{"discovery"}}); code != 204 {
		t.Fatalf("token worker posing as the edge agent got %d", code)
	}
	edge.Cfg.Pools = []string{"discovery"}
	if got, err := edge.Once(e.ctx); err != nil || !got {
		t.Fatalf("edge agent did not claim its site's job: %v %v", got, err)
	}
	if c := m(e.do("GET", o+"/connections/"+cid, tok, nil, 200)["connection"]); c["status"] != "connected" {
		t.Fatalf("site connection after the edge agent ran: %v", c)
	}
	var owner string
	if err := e.srv.DB.System(e.ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(e.ctx, `SELECT lease_owner FROM jobs WHERE kind='discovery.run' AND input->'connection'->>'id'=$1 ORDER BY created_at DESC LIMIT 1`, cid).Scan(&owner)
	}); err != nil || owner != "edge-plant-7" {
		t.Fatalf("site job ran on %q (%v)", owner, err)
	}

	// ---- the agent never takes central or other organizations' work ----
	e.do("POST", o+"/connections", tok, map[string]any{"name": "central-sim", "provider": "simulated", "discover": true}, 201)
	e.do("POST", "/api/v1/orgs/bobco/connections", btok, map[string]any{"name": "bob-sim", "provider": "simulated", "discover": true}, 201)
	if got, err := edge.Once(e.ctx); err != nil || got {
		t.Fatalf("edge agent claimed central work: %v %v", got, err)
	}
	if got, err := e.w.Once(e.ctx); err != nil || !got {
		t.Fatalf("central worker did not take central work: %v %v", got, err)
	}

	// ---- moving a connection back to central, and a job spanning two sites ----
	e.do("PATCH", o+"/connections/"+cid, tok, map[string]any{"site": "bad site"}, 400)
	other := m(e.do("POST", o+"/connections", tok, map[string]any{"name": "branch-db", "provider": "postgresql", "secret_ref": ref, "config": cfg, "site": "branch-2"}, 201)["connection"])["id"].(string)
	orgID := mustOrgID(e, tok, "acme")
	err = e.srv.DB.InTenant(e.ctx, orgID, func(tx pgx.Tx) error {
		_, err := e.srv.Engine.Enqueue(e.ctx, tx, workflow.Spec{TenantID: orgID, CellID: "cell-test", Pool: jobs.PoolTransfers, Kind: jobs.KindTransferRun, Key: "cross-site",
			Input: jobs.TransferInput{Connection: jobs.ConnectionRef{ID: cid}, Target: jobs.ConnectionRef{ID: other}}})
		return err
	})
	if !errors.Is(err, workflow.ErrSiteMismatch) {
		t.Fatalf("a job across two sites was queued: %v", err)
	}
	if c := m(e.do("PATCH", o+"/connections/"+cid, tok, map[string]any{"site": ""}, 200)["connection"]); c["site"] != nil {
		t.Fatalf("connection still pinned: %v", c)
	}

	// ---- revocation ----
	e.do("POST", o+"/edge-agents/edge-plant-7/revoke", tok, nil, 200)
	if _, err := edge.Once(e.ctx); err == nil {
		t.Fatal("revoked edge agent still claims")
	}
	if lastAuditSeqAction(e, tok, "edge_agent.enrollment_created") == 0 || lastAuditSeqAction(e, tok, "edge_agent.revoked") == 0 {
		t.Fatal("edge agent audit entries missing")
	}
}
