package zabbix

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

func TestLiveZabbix(t *testing.T) {
	p := New()
	providertest.Describe(t, p)
	base := providertest.Env(t, "AETHER_TEST_ZABBIX", "scripts/test-targets.sh infra")
	tok, err := os.ReadFile(providertest.Env(t, "AETHER_TEST_ZABBIX_TOKEN", ""))
	if err != nil {
		t.Fatal(err)
	}
	conn := provider.Connection{ID: "zbx", Config: map[string]any{"url": base, "allow_http": true}, Secret: strings.TrimSpace(string(tok))}
	ctx := context.Background()
	for i := 0; ; i++ {
		if err := p.Health(ctx, conn); err == nil {
			break
		} else if i > 60 {
			t.Fatalf("health: %v", err)
		}
		time.Sleep(time.Second)
	}
	bad := conn
	bad.Secret = strings.Repeat("0", 64)
	if err := p.Health(ctx, bad); provider.Normalize(err).Code != provider.CodeAuth {
		t.Fatalf("a wrong token must be an auth failure: %v", err)
	}

	// A host to manage.
	a, _ := client(conn)
	stamp := time.Now().UTC().Format("150405")
	hostName := "aeth-web-" + stamp
	var grp []struct {
		ID string `json:"groupid"`
	}
	if err := a.call(ctx, "hostgroup.get", map[string]any{"output": []string{"groupid"}, "filter": map[string]any{"name": []string{"Linux servers"}}}, &grp); err != nil || len(grp) != 1 {
		t.Fatalf("group: %v %v", grp, err)
	}
	if err := a.call(ctx, "host.create", map[string]any{"host": hostName, "groups": []any{map[string]any{"groupid": grp[0].ID}},
		"interfaces": []any{map[string]any{"type": 1, "main": 1, "useip": 1, "ip": "127.0.0.1", "dns": "", "port": "10050"}}}, nil); err != nil {
		t.Fatal(err)
	}

	name := "deploy " + stamp
	params := map[string]any{"name": name, "hosts": []any{hostName}, "host_groups": []any{"Zabbix servers"}, "duration_minutes": 30, "description": "checkout release " + stamp}
	providertest.Refused(t, p, conn, "zabbix.create_maintenance", map[string]any{"name": name, "hosts": []any{hostName}, "duration_minutes": 30})
	providertest.Refused(t, p, conn, "zabbix.create_maintenance", map[string]any{"name": name, "hosts": []any{hostName}, "duration_minutes": 60 * 24 * 30, "description": "x"})
	if err := providertest.Refused(t, p, conn, "zabbix.create_maintenance", map[string]any{"name": name, "hosts": []any{"no-such-host"}, "duration_minutes": 30, "description": "x"}); provider.Normalize(err).Code != provider.CodeNotFound {
		t.Fatalf("unknown host: %v", err)
	}
	pl, vr := providertest.Cycle(t, p, conn, "zabbix.create_maintenance", params, provider.Verified)
	if len(pl.Warnings) == 0 || pl.Facts["active_problems"] == nil || len(vr.Checks) != 3 {
		t.Fatalf("maintenance: %+v %+v", pl, vr)
	}
	if pl := providertest.Plan(t, p, conn, "zabbix.create_maintenance", params); !pl.Noop {
		t.Fatal("an existing maintenance is a noop")
	}
	obs, n := providertest.Discover(t, p, conn)
	if n["zabbix.server"] != 1 || n["zabbix.host"] < 2 || n["zabbix.host_group"] < 2 || n["zabbix.maintenance"] < 1 {
		t.Fatalf("discovered %v", n)
	}
	var sup int
	for _, r := range obs.Relationships {
		if r.Type == "suppresses" {
			sup++
		}
	}
	if sup < 2 {
		t.Fatalf("maintenance relationships: %d", sup)
	}
	providertest.Cycle(t, p, conn, "zabbix.delete_maintenance", map[string]any{"name": name}, provider.Verified)
	if pl := providertest.Plan(t, p, conn, "zabbix.delete_maintenance", map[string]any{"name": name}); !pl.Noop {
		t.Fatal("deleting an absent maintenance is a noop")
	}

	pl, _ = providertest.Cycle(t, p, conn, "zabbix.set_host_status", map[string]any{"host": hostName, "monitored": false}, provider.Verified)
	if pl.Facts["previous_monitored"] != true || len(pl.Warnings) == 0 {
		t.Fatalf("disable: %+v", pl)
	}
	providertest.Cycle(t, p, conn, "zabbix.set_host_status", map[string]any{"host": hostName, "monitored": true}, provider.Verified)
	if pl := providertest.Plan(t, p, conn, "zabbix.set_host_status", map[string]any{"host": hostName, "monitored": true}); !pl.Noop {
		t.Fatal("already monitored is a noop")
	}
}
