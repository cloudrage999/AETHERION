package api_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"
)

// TestMessagingExplorer browses a live Kafka broker through the API: an overview with lag and
// dead-letter routes, an audited peek that viewers cannot read, and a dead-letter replay that
// goes through the change pipeline (CAP-DAT-009, CAP-DAT-010).
func TestMessagingExplorer(t *testing.T) {
	addr := os.Getenv("AETHER_TEST_KAFKA")
	if addr == "" {
		t.Skip("AETHER_TEST_KAFKA not set (scripts/test-targets.sh data)")
	}
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	org := "acme"
	o := "/api/v1/orgs/" + org
	ctx := context.Background()
	sfx := time.Now().UTC().Format("150405.000")
	main, dlq, group := "e2e-orders-"+sfx, "e2e-orders-"+sfx+".dlq", "e2e-billing-"+sfx
	cl, err := kgo.NewClient(kgo.SeedBrokers(addr))
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	adm := kadm.NewClient(cl)
	if _, err := adm.CreateTopics(ctx, 1, 1, nil, main, dlq); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = adm.DeleteTopics(ctx, main, dlq); _, _ = adm.DeleteGroup(ctx, group) }()
	var recs []*kgo.Record
	for i := 0; i < 4; i++ {
		recs = append(recs, &kgo.Record{Topic: dlq, Value: []byte(`{"order":` + string(rune('1'+i)) + `,"card":"4111111111111111"}`)}, &kgo.Record{Topic: main, Value: []byte("ok")})
	}
	if err := cl.ProduceSync(ctx, recs...).FirstErr(); err != nil {
		t.Fatal(err)
	}
	if _, err := adm.CommitOffsets(ctx, group, kadm.OffsetsFromRecords(kgo.Record{Topic: main, Partition: 0, Offset: 0})); err != nil {
		t.Fatal(err)
	}

	conn := e.do("POST", o+"/connections", tok, map[string]any{"name": "kafka-" + sfx, "provider": "kafka", "config": map[string]any{"brokers": []any{addr}}}, 201)["connection"].(map[string]any)["id"].(string)
	wait := func(id, as string) map[string]any {
		var x map[string]any
		e.drive(func() bool {
			x = e.do("GET", o+"/messaging/requests/"+id, as, nil, 200)["request"].(map[string]any)
			return x["status"] != "queued"
		})
		if x["status"] != "succeeded" {
			t.Fatalf("request failed: %v", x["error"])
		}
		return x["result"].(map[string]any)
	}

	ov := wait(e.do("POST", o+"/connections/"+conn+"/messaging/overview", tok, nil, 202)["request"].(map[string]any)["id"].(string), tok)
	found := false
	for _, d := range ov["destinations"].([]any) {
		m := d.(map[string]any)
		if m["name"] == main {
			found = m["dead_letter_target"] == dlq && m["messages"].(float64) == 4
		}
	}
	lag := -1.0
	for _, g := range ov["groups"].([]any) {
		if m := g.(map[string]any); m["name"] == group {
			lag = m["lag"].(float64)
		}
	}
	if !found || lag != 3 {
		t.Fatalf("overview: found=%v lag=%v", found, lag)
	}

	peekID := e.do("POST", o+"/connections/"+conn+"/messaging/peek", tok, map[string]any{"destination": dlq, "limit": 10, "max_payload_bytes": 12}, 202)["request"].(map[string]any)["id"].(string)
	pk := wait(peekID, tok)
	msgs := pk["messages"].([]any)
	if len(msgs) != 4 || msgs[0].(map[string]any)["truncated"] != true || len(msgs[0].(map[string]any)["payload"].(string)) != 12 {
		t.Fatalf("peek: %v", msgs)
	}
	// Viewers can see overviews but not payloads.
	e.do("POST", o+"/members", tok, map[string]any{"email": "msg-viewer@example.test", "display_name": "Viewer", "role": "viewer", "password": "viewer-long-password"}, 201)
	viewer := e.login("msg-viewer@example.test", "viewer-long-password")
	e.do("GET", o+"/messaging/requests/"+peekID, viewer, nil, 403)
	e.do("POST", o+"/connections/"+conn+"/messaging/peek", viewer, map[string]any{"destination": dlq}, 403)
	e.do("POST", o+"/connections/"+conn+"/messaging/peek", tok, map[string]any{}, 400)

	audit := e.do("GET", o+"/audit?action=messaging.peek.requested", tok, nil, 200)["items"].([]any)
	if len(audit) == 0 {
		t.Fatal("peeks are audited")
	}

	// Replay two dead letters through the change pipeline.
	c := e.do("POST", o+"/changes", tok, map[string]any{"connection_id": conn, "operation": "kafka.replay",
		"params": map[string]any{"source_topic": dlq, "from_offset": 0, "to_offset": 2, "target_topic": main}}, 201)
	got := e.waitTerminal(tok, org, c["id"].(string))
	if got["status"] == "awaiting_approval" {
		e.do("POST", o+"/members", tok, map[string]any{"email": "msg-appr@example.test", "display_name": "Approver", "role": "approver", "password": "approver-long-password"}, 201)
		appr := e.login("msg-appr@example.test", "approver-long-password")
		e.do("POST", o+"/changes/"+c["id"].(string)+"/approve", appr, map[string]any{"comment": "replay"}, 200)
		got = e.waitTerminal(tok, org, c["id"].(string))
	}
	if got["status"] != "succeeded" {
		t.Fatalf("replay change: %v %v", got["status"], got["verification"])
	}
	end, _ := adm.ListEndOffsets(ctx, main)
	if o, _ := end.Lookup(main, 0); o.Offset != 6 {
		t.Fatalf("main topic end offset %d, want 6", o.Offset)
	}
}
