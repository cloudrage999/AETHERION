package azure

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/aetherion/aetherion/pkg/provider"
)

func TestListReadsEveryPageOrFails(t *testing.T) {
	pages := 25
	f := &fake{power: map[string]string{}, snaps: map[string]map[string]any{}, ops: map[string]int{}}
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/resourcegroups") {
			f.ServeHTTP(w, r)
			return
		}
		i, _ := strconv.Atoi(r.URL.Query().Get("$skiptoken"))
		out := map[string]any{"value": []any{map[string]any{"name": fmt.Sprintf("rg-%d", i)}}}
		if i+1 < pages {
			out["nextLink"] = fmt.Sprintf("%s%s?api-version=x&$skiptoken=%d", srv.URL, r.URL.Path, i+1)
		}
		json.NewEncoder(w).Encode(out)
	}))
	defer srv.Close()
	c, err := newClient(t.Context(), provider.Connection{ID: "az", Config: map[string]any{"tenant_id": tenant, "client_id": app, "subscription_id": sub,
		"authority_host": srv.URL, "resource_manager": srv.URL, "allow_http": true}, Secret: "s3cret"})
	if err != nil {
		t.Fatal(err)
	}
	var raw []json.RawMessage
	if err := c.list(t.Context(), "/subscriptions/"+sub+"/resourcegroups", rgAPI, &raw); err != nil || len(raw) != pages {
		t.Fatalf("read %d of %d: %v", len(raw), pages, err)
	}
	pages = maxPages + 1
	raw = nil
	if err := c.list(t.Context(), "/subscriptions/"+sub+"/resourcegroups", rgAPI, &raw); err == nil {
		t.Fatal("a list cut at the limit was accepted as complete")
	}
}
