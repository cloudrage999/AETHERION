package openstack

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/aetherion/aetherion/pkg/provider"
)

// paged answers lists like Nova and Glance do: by marker, and never more than cap items.
type paged struct {
	*fake
	n, cap int
}

func (p *paged) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	key := map[string]string{"/compute/v2.1/servers/detail": "servers", "/image/v2/images": "images", "/volume/v3/p1/volumes/detail": "volumes"}[r.URL.Path]
	if key == "" {
		p.fake.ServeHTTP(w, r)
		return
	}
	start := 0
	if m := r.URL.Query().Get("marker"); m != "" {
		start, _ = strconv.Atoi(m)
		start++
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	items := []any{}
	for i := start; i < p.n && len(items) < min(limit, p.cap); i++ {
		items = append(items, map[string]any{"id": strconv.Itoa(i), "name": fmt.Sprintf("x-%d", i), "status": "ACTIVE"})
	}
	json.NewEncoder(w).Encode(map[string]any{key: items})
}

func TestListsReadEveryPage(t *testing.T) {
	f := &paged{fake: &fake{}, n: 1203, cap: 400}
	srv := httptest.NewServer(f)
	defer srv.Close()
	f.url = srv.URL
	cn := provider.Connection{ID: "os", Config: map[string]any{"auth_url": srv.URL + "/v3", "username": "aeth", "project": "demo", "region": "RegionOne", "allow_http": true}, Secret: "pw-1"}
	o, err := New().Discover(t.Context(), cn)
	if err != nil {
		t.Fatal(err)
	}
	n := map[string]int{}
	for _, e := range o.Entities {
		n[e.Type]++
	}
	if n["openstack.server"] != 1203 || n["openstack.image"] != 1203 || n["openstack.volume"] != 1203 || n["openstack.network"] != 1 {
		t.Fatalf("entities %v", n)
	}
	s, err := login(t.Context(), cn)
	if err != nil {
		t.Fatal(err)
	}
	if hit, err := findServer(t.Context(), s, "x-1202"); err != nil || hit == nil {
		t.Fatalf("a server on a later page reads as absent: %v", err)
	}
	f.n = maxPages*400 + 1
	if _, err := New().Discover(t.Context(), cn); err == nil {
		t.Fatal("a list cut at the limit was accepted as complete")
	}
}
