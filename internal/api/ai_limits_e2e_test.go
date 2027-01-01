package api_test

// AI limits under load: requests sent at once cannot all pass a limit that only one of them
// fits, and a caller that hangs up still pays for the answer the provider produced.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/aetherion/aetherion/internal/ai"
	"github.com/aetherion/aetherion/internal/nexus"
)

func TestAILimitsHoldUnderConcurrency(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	a := "/api/v1/orgs/acme/ai"
	ai.AllowPrivateURLs = true
	defer func() { ai.AllowPrivateURLs = false }()
	llm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			time.Sleep(400 * time.Millisecond)
		}
		fmt.Fprint(w, `{"message":{"role":"assistant","content":"hi"},"done":true,"done_reason":"stop","prompt_eval_count":40,"eval_count":8}`)
	}))
	defer llm.Close()
	ep := e.do("POST", a+"/endpoints", tok, map[string]any{"name": "slow", "provider": "ollama", "base_url": llm.URL}, 201)["id"].(string)
	m := e.do("POST", a+"/models", tok, map[string]any{"name": "m", "version": "1", "endpoint_id": ep, "upstream_model": "m"}, 201)["id"].(string)
	e.do("PUT", a+"/aliases/chat", tok, map[string]any{"targets": []string{m}}, 200)
	e.do("PUT", a+"/policy", tok, map[string]any{"rpm": 3}, 200)
	body, _ := json.Marshal(map[string]any{"model": "chat", "max_tokens": 100, "messages": []any{map[string]any{"role": "user", "content": "hi"}}})
	post := func(ctx context.Context) int {
		req, _ := http.NewRequestWithContext(ctx, "POST", e.ts.URL+a+"/chat", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	burst := func(n int) map[int]int {
		var mu sync.Mutex
		var wg sync.WaitGroup
		got := map[int]int{}
		for range n {
			wg.Add(1)
			go func() {
				defer wg.Done()
				c := post(t.Context())
				mu.Lock()
				got[c]++
				mu.Unlock()
			}()
		}
		wg.Wait()
		return got
	}
	if got := burst(10); got[200] != 3 || got[429] != 7 {
		t.Fatalf("10 requests at once under a limit of 3 a minute: %v", got)
	}
	clear := func() {
		if _, err := e.srv.DB.Pool.Exec(e.ctx, `DELETE FROM ai_requests`); err != nil {
			t.Fatal(err)
		}
	}
	clear()
	// Each request may use about 101 tokens, so two running ones reach 200.
	e.do("PUT", a+"/policy", tok, map[string]any{"rpm": 0, "user_daily_tokens": 200}, 200)
	if got := burst(10); got[200] != 2 || got[429] != 8 {
		t.Fatalf("10 requests at once under a budget of 200 tokens: %v", got)
	}
	clear()
	e.do("PUT", a+"/policy", tok, map[string]any{"rpm": 0}, 200)
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	post(ctx)
	var tokens, left int
	for range 50 {
		time.Sleep(50 * time.Millisecond)
		if err := e.srv.DB.Pool.QueryRow(e.ctx, `SELECT (SELECT COALESCE(sum(input_tokens+output_tokens),0) FROM ai_requests), (SELECT count(*) FROM ai_reservations)`).Scan(&tokens, &left); err != nil {
			t.Fatal(err)
		}
		if tokens > 0 {
			break
		}
	}
	if tokens != 48 || left != 0 {
		t.Fatalf("after the caller hung up: %d tokens recorded, %d reservations left", tokens, left)
	}
}

// What could not be read is part of the answer.
func TestBlastRadiusNamesUnreadSystems(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	for _, n := range []string{"billing", "partial", "fine"} {
		id := e.do("POST", o+"/connections", tok, map[string]any{"name": n, "provider": "simulated"}, 201)["connection"].(map[string]any)["id"].(string)
		e.do("POST", o+"/connections/"+id+"/discover", tok, nil, 202)
	}
	e.drive(func() bool {
		var n int
		_ = e.srv.DB.Pool.QueryRow(e.ctx, `SELECT count(*) FROM connections WHERE status='connected'`).Scan(&n)
		return n == 3
	})
	if _, err := e.srv.DB.Pool.Exec(e.ctx, `UPDATE connections SET last_warnings='[]', status=CASE name WHEN 'billing' THEN 'error' ELSE status END;
		UPDATE connections SET last_warnings='["cut off"]' WHERE name='partial'`); err != nil {
		t.Fatal(err)
	}
	var imp *nexus.Impact
	if err := e.srv.DB.InTenant(e.ctx, mustOrgID(e, tok, "acme"), func(tx pgx.Tx) error {
		var id string
		if err := tx.QueryRow(e.ctx, `SELECT id FROM entities LIMIT 1`).Scan(&id); err != nil {
			return err
		}
		var err error
		imp, err = nexus.BlastRadius(e.ctx, tx, id, 3)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	all := fmt.Sprint(imp.Unknowns)
	if !bytes.Contains([]byte(all), []byte("failed for billing.")) || !bytes.Contains([]byte(all), []byte("warnings of partial.")) {
		t.Fatalf("unknowns: %s", all)
	}
}
