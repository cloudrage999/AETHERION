package velero

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/kubeapi"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

func TestParse(t *testing.T) {
	cfg := &kubeapi.Config{Namespaces: []string{"apps"}}
	bad := []provider.ChangeRequest{
		{Operation: "velero.create_backup", Params: map[string]any{"name": "Bad"}},
		{Operation: "velero.create_backup", Params: map[string]any{"name": "b"}},
		{Operation: "velero.create_backup", Params: map[string]any{"name": "b", "namespaces": []any{"other"}}},
		{Operation: "velero.create_schedule", Params: map[string]any{"name": "s", "namespaces": []any{"apps"}, "cron": "often"}},
		{Operation: "velero.restore", Params: map[string]any{"name": "r", "backup": "b", "existing_resource_policy": "replace"}},
		{Operation: "velero.restore", Params: map[string]any{"name": "r", "backup": "b", "namespace_mapping": map[string]any{"apps": "other"}}},
	}
	for _, r := range bad {
		if _, err := parse(r, cfg); err == nil {
			t.Fatalf("accepted %+v", r)
		}
	}
	q, err := parse(provider.ChangeRequest{Operation: "velero.create_backup", Params: map[string]any{"name": "b", "namespaces": []any{"apps"}, "label_selector": "app=web,tier=db"}}, cfg)
	if err != nil || len(q.template()["labelSelector"].(map[string]any)["matchLabels"].(map[string]any)) != 2 {
		t.Fatalf("%v %v", err, q.template())
	}
}

func liveConn(t *testing.T) provider.Connection {
	t.Helper()
	srv := providertest.Env(t, "AETHER_TEST_K8S_SERVER", "scripts/test-targets.sh k3s")
	providertest.Env(t, "AETHER_TEST_VELERO_CRDS", "scripts/test-targets.sh velero-crds")
	tok, err := os.ReadFile(os.Getenv("AETHER_TEST_K8S_TOKEN"))
	if err != nil {
		t.Fatal(err)
	}
	ca, err := os.ReadFile(os.Getenv("AETHER_TEST_K8S_CA"))
	if err != nil {
		t.Fatal(err)
	}
	return provider.Connection{ID: "velero", Secret: string(tok), Config: map[string]any{"server": srv, "ca_cert": string(ca), "wait_seconds": 120}}
}

// simulate plays Velero's controller against the real CRDs when the controller cannot run:
// storage locations become Available, schedules Enabled, backups and restores Completed (or
// PartiallyFailed for names starting "fail-"), and delete requests remove their backup.
// Everything it writes is status a real Velero would write; nothing else is faked.
func simulate(ctx context.Context, t *testing.T, c *kubeapi.Client) {
	p := func(pl, n string) string { return kubeapi.Path(gv, "velero", pl, n) }
	for ctx.Err() == nil {
		for _, pl := range []string{"backupstoragelocations", "schedules", "backups", "restores"} {
			items, _ := c.List(ctx, p(pl, ""))
			for _, it := range items {
				name := kubeapi.Str(it, "metadata", "name")
				if kubeapi.Str(it, "status", "phase") != "" {
					continue
				}
				st := map[string]any{"phase": "Completed"}
				switch pl {
				case "backupstoragelocations":
					st = map[string]any{"phase": "Available", "lastValidationTime": time.Now().UTC().Format(time.RFC3339)}
				case "schedules":
					st = map[string]any{"phase": "Enabled"}
				case "backups":
					st["progress"] = map[string]any{"itemsBackedUp": 7, "totalItems": 7}
					st["completionTimestamp"] = time.Now().UTC().Format(time.RFC3339)
				}
				if strings.HasPrefix(name, "fail-") {
					st["phase"], st["errors"] = "PartiallyFailed", 2
				}
				c.MergePatch(ctx, p(pl, name), map[string]any{"status": st})
			}
		}
		dels, _ := c.List(ctx, p("deletebackuprequests", ""))
		for _, d := range dels {
			c.Delete(ctx, p("backups", kubeapi.Str(d, "spec", "backupName")))
			c.Delete(ctx, p("deletebackuprequests", kubeapi.Str(d, "metadata", "name")))
		}
		time.Sleep(300 * time.Millisecond)
	}
}

// TestLiveVelero drives the provider against Velero's CRDs on a real API server. Without
// AETHER_TEST_VELERO_LIVE the controller is simulated (see simulate); with it (CI kind job) a
// real Velero processes everything against S3-compatible storage.
func TestLiveVelero(t *testing.T) {
	p := New()
	p.Poll = 500 * time.Millisecond
	providertest.Describe(t, p)
	conn := liveConn(t)
	live := os.Getenv("AETHER_TEST_VELERO_LIVE") != ""
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c, err := kubeapi.New(conn, "velero-test")
	if err != nil {
		t.Fatal(err)
	}
	sfx := fmt.Sprint(time.Now().UnixNano() % 1e6)
	src, dst := "aeth-vsrc-"+sfx, "aeth-vdst-"+sfx
	for _, ns := range []string{src, dst} {
		ns := ns
		t.Cleanup(func() { c.Delete(context.Background(), "/api/v1/namespaces/"+ns) })
	}
	if _, err := c.Create(ctx, "/api/v1/namespaces", map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": src}}, false); err != nil {
		t.Fatal(err)
	}
	c.Create(ctx, "/api/v1/namespaces/"+src+"/configmaps", map[string]any{"apiVersion": "v1", "kind": "ConfigMap", "metadata": map[string]any{"name": "app-config"}, "data": map[string]any{"k": "v"}}, false)
	if !live {
		if bsl, _ := c.Get(ctx, kubeapi.Path(gv, "velero", "backupstoragelocations", "default")); bsl == nil {
			if _, err := c.Create(ctx, kubeapi.Path(gv, "velero", "backupstoragelocations", ""), map[string]any{"apiVersion": gv, "kind": "BackupStorageLocation",
				"metadata": map[string]any{"name": "default", "namespace": "velero"},
				"spec":     map[string]any{"provider": "aws", "default": true, "objectStorage": map[string]any{"bucket": "velero"}, "config": map[string]any{"s3Url": "http://127.0.0.1:8333"}}}, false); err != nil {
				t.Fatal(err)
			}
		}
		go simulate(ctx, t, c)
	}
	deadline := time.Now().Add(60 * time.Second)
	for p.Health(ctx, conn) != nil {
		if time.Now().After(deadline) {
			t.Fatal(p.Health(ctx, conn))
		}
		time.Sleep(time.Second)
	}
	limited := provider.Connection{ID: "v", Secret: conn.Secret, Config: map[string]any{"server": conn.Config["server"], "ca_cert": conn.Config["ca_cert"], "namespaces": []any{dst}}}
	providertest.Refused(t, p, limited, "velero.create_backup", map[string]any{"name": "b-" + sfx, "namespaces": []any{src}})
	providertest.Refused(t, p, conn, "velero.restore", map[string]any{"name": "r0-" + sfx, "backup": "missing-" + sfx})

	backup := "b-" + sfx
	t.Cleanup(func() {
		for _, x := range []string{"backups/" + backup, "backups/fail-" + sfx, "restores/r-" + sfx, "schedules/s-" + sfx} {
			pl, n, _ := strings.Cut(x, "/")
			c.Delete(context.Background(), kubeapi.Path(gv, "velero", pl, n))
		}
	})
	providertest.Cycle(t, p, conn, "velero.create_backup", map[string]any{"name": backup, "namespaces": []any{src}, "ttl_hours": 24, "exclude_resources": []any{"secrets"}}, provider.Verified)
	if pl := providertest.Plan(t, p, conn, "velero.create_backup", map[string]any{"name": backup, "namespaces": []any{src}}); !pl.Noop {
		t.Fatal("existing backup is not a noop")
	}
	b, _ := c.Get(ctx, kubeapi.Path(gv, "velero", "backups", backup))
	if kubeapi.Str(b, "spec", "ttl") != "24h0m0s" || kubeapi.Field(b, "spec", "snapshotVolumes") != false || kubeapi.Field(b, "spec", "excludedResources") == nil {
		t.Fatalf("backup spec: %v", b["spec"])
	}

	if !live {
		// A partially failed backup is verification_failed, and is never restored.
		providertest.Cycle(t, p, conn, "velero.create_backup", map[string]any{"name": "fail-" + sfx, "namespaces": []any{src}}, provider.VerifyFailed)
		providertest.Refused(t, p, conn, "velero.restore", map[string]any{"name": "r1-" + sfx, "backup": "fail-" + sfx})
		// An object of the same name that AETHERION did not create is a conflict.
		c.Create(ctx, kubeapi.Path(gv, "velero", "schedules", ""), map[string]any{"apiVersion": gv, "kind": "Schedule", "metadata": map[string]any{"name": "theirs-" + sfx, "namespace": "velero"},
			"spec": map[string]any{"schedule": "@daily", "template": map[string]any{}}}, false)
		t.Cleanup(func() { c.Delete(context.Background(), kubeapi.Path(gv, "velero", "schedules", "theirs-"+sfx)) })
		providertest.Refused(t, p, conn, "velero.create_schedule", map[string]any{"name": "theirs-" + sfx, "namespaces": []any{src}, "cron": "@daily"})
	}

	pl, _ := providertest.Cycle(t, p, conn, "velero.restore", map[string]any{"name": "r-" + sfx, "backup": backup, "namespace_mapping": map[string]any{src: dst}}, provider.Verified)
	if len(pl.Warnings) != 1 || pl.Facts["backup_items"] == nil {
		t.Fatalf("restore plan: %+v", pl)
	}
	if live {
		if cm, _ := c.Get(ctx, "/api/v1/namespaces/"+dst+"/configmaps/app-config"); cm == nil {
			t.Fatal("the restore did not recreate the config map in the mapped namespace")
		}
	}
	providertest.Cycle(t, p, conn, "velero.create_schedule", map[string]any{"name": "s-" + sfx, "namespaces": []any{src}, "cron": "0 3 * * *"}, provider.Verified)

	obs, n := providertest.Discover(t, p, conn)
	if n["velero.installation"] != 1 || n["velero.storage_location"] < 1 || n["velero.backup"] < 1 || n["velero.restore"] < 1 || n["velero.schedule"] < 1 {
		t.Fatalf("discovered %v", n)
	}
	for _, e := range obs.Entities {
		if e.Type == "velero.backup" && e.Name == backup && (e.ObservedState["phase"] != "Completed" || e.ObservedState["items_backed_up"] == 0) {
			t.Fatalf("backup entity: %+v", e)
		}
	}
	providertest.Cycle(t, p, conn, "velero.delete_schedule", map[string]any{"name": "s-" + sfx}, provider.Verified)
	providertest.Cycle(t, p, conn, "velero.delete_backup", map[string]any{"name": backup}, provider.Verified)
	if pl := providertest.Plan(t, p, conn, "velero.delete_backup", map[string]any{"name": backup}); !pl.Noop {
		t.Fatal("deleted backup is not a noop")
	}
}
