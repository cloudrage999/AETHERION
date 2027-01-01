package api_test

import (
	"context"
	"fmt"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// TestDatabaseOutageIsReportedAsOne takes the database away. Every operation has to say that the
// service is not available. A 401 would sign everybody out of the console, a 404 would say that
// their organization is gone, and a worker would give up on its job.
func TestDatabaseOutageIsReportedAsOne(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	ctx := context.Background()
	cfg := e.srv.DB.Pool.Config().ConnConfig.Copy()
	name := pgx.Identifier{cfg.Database}.Sanitize()
	cfg.Database = "postgres"
	admin, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(ctx) //nolint:errcheck
	set := func(allowed bool) {
		if _, err := admin.Exec(ctx, fmt.Sprintf("ALTER DATABASE %s ALLOW_CONNECTIONS %v", name, allowed)); err != nil {
			t.Fatal(err)
		}
	}
	set(false)
	defer set(true)
	if _, err := admin.Exec(ctx, `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname=$1`, e.srv.DB.Pool.Config().ConnConfig.Database); err != nil {
		t.Fatal(err)
	}

	each(t, operations(t), func(o operation) (bad []string) {
		if o.Public {
			return nil
		}
		a, err := e.call(o.Method, o.wellFormed("acme"), tok, "", o.plausible())
		if err != nil || a.Status != 503 {
			bad = append(bad, fmt.Sprintf("%s: %d, want 503: %s %v", o, a.Status, clip(a.Body), err))
		}
		return bad
	})
	e.do("POST", "/api/v1/auth/login", "", map[string]any{"email": adminEmail, "password": adminPass}, 503)
	job := "jobs/" + uuid.NewString()
	for p, body := range map[string]string{"claim": `{"pools":["changes"]}`, job + "/heartbeat": `{}`, job + "/credentials": `{}`,
		job + "/complete": `{"result":{}}`, job + "/fail": `{"class":"transient","message":"x"}`} {
		e.raw("POST", "/worker/v1/"+p, workerTok, []byte(body), map[string]string{"X-Aether-Worker-ID": "w1", "X-Aether-Job-Attempt": "1"}, 503)
	}

	set(true)
	e.do("GET", "/api/v1/orgs/acme/changes", tok, nil, 200) // the session is still there
}
