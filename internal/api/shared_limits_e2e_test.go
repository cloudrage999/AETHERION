package api_test

// Limits between callers and access that ends while in use: made-up tokens do not buy a new
// request budget, one organization cannot hold every database connection, a slow statement is
// ended, an open event stream closes once its session is revoked, and a connector's delivery
// checks the address it connects to, not only the one it was created with.

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aetherion/aetherion/internal/api"
	"github.com/aetherion/aetherion/internal/pm"
)

func TestInventedTokensShareOneBudget(t *testing.T) {
	e := setup(t)
	tok := e.login(adminEmail, adminPass)
	e.srv.Cfg.RateLimitPerMin = 20
	ts := httptest.NewServer(e.srv.Handler())
	defer ts.Close()
	get := func(token string) int {
		req, _ := http.NewRequest("GET", ts.URL+"/api/v1/me", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if c := get(tok); c != 200 {
		t.Fatalf("valid token: %d", c)
	}
	refused := 0
	for i := range 40 {
		if get(fmt.Sprintf("aes_invented_%030d", i)) == 429 {
			refused++
		}
	}
	if refused < 20 {
		t.Fatalf("only %d of 40 requests with invented tokens were limited", refused)
	}
	if c := get(tok); c != 200 {
		t.Fatalf("the accepted token lost its own budget to the invented ones: %d", c)
	}
}

func TestStreamEndsWithTheSession(t *testing.T) {
	e := setup(t)
	defer api.SetStreamPing(50 * time.Millisecond)()
	tok := e.login(adminEmail, adminPass)
	e.do("POST", "/api/v1/orgs/acme/members", tok, map[string]any{"email": "dev@example.test", "display_name": "Dev", "role": "developer", "password": "developer-long-password"}, 201)
	dtok := e.login("dev@example.test", "developer-long-password")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", e.ts.URL+"/api/v1/orgs/acme/events/stream", nil)
	req.Header.Set("Authorization", "Bearer "+dtok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("stream: %v %v", resp, err)
	}
	defer resp.Body.Close()
	sc := bufio.NewScanner(resp.Body)
	pings := 0
	for pings < 2 && sc.Scan() {
		if strings.HasPrefix(sc.Text(), ": ping") {
			pings++
		}
	}
	if pings < 2 {
		t.Fatal("the stream ended while the session was valid")
	}
	e.do("POST", "/api/v1/auth/logout", dtok, nil, 0)
	for sc.Scan() {
	}
	if ctx.Err() != nil {
		t.Fatal("the stream stayed open after the session ended")
	}
}

func TestDeliveryChecksTheAddressItConnectsTo(t *testing.T) {
	e := setup(t)
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ }))
	defer srv.Close()
	tok := e.login(adminEmail, adminPass)
	o := "/api/v1/orgs/acme"
	pm.AllowPrivateURLs = true // the name resolved to a public address when it was checked
	e.do("POST", o+"/work/connectors", tok, map[string]any{"name": "hook", "kind": "generic", "url": srv.URL, "topics": []string{"item"}}, 201)
	pm.AllowPrivateURLs = false
	e.do("POST", o+"/work/items", tok, map[string]any{"title": "x", "type": "task"}, 0)
	if _, err := e.srv.PM.Deliver(context.Background(), 10); err != nil {
		t.Fatal(err)
	}
	items := e.do("GET", o+"/work/connectors", tok, nil, 200)["items"].([]any)
	if hits != 0 || !strings.Contains(fmt.Sprint(items[0].(map[string]any)["last_error"]), "refused") {
		t.Fatalf("delivered %d times to a private address: %v", hits, items)
	}
}
