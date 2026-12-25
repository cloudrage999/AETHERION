package openstack

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

// fake is a SIMULATED OpenStack: Keystone v3 tokens with a catalog, and the Nova, Glance,
// Neutron and Cinder calls the provider makes. Changes settle on the next read. It is not
// OpenStack.
type fake struct {
	mu      sync.Mutex
	url     string
	servers map[string]map[string]any
	images  []map[string]any
	failSrv string
}

const token = "gAAAA-simulated-token"

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	js := func(code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(v)
	}
	body, _ := io.ReadAll(r.Body)
	if r.URL.Path == "/v3/auth/tokens" && r.Method == "POST" {
		var a struct {
			Auth struct {
				Identity struct {
					Methods  []string
					Password struct {
						User struct{ Name, Password string }
					}
					ApplicationCredential struct{ ID, Secret string } `json:"application_credential"`
				}
			}
		}
		json.Unmarshal(body, &a)
		id := a.Auth.Identity
		ok := (len(id.Methods) == 1 && id.Methods[0] == "password" && id.Password.User.Name == "aeth" && id.Password.User.Password == "pw-1") ||
			(len(id.Methods) == 1 && id.Methods[0] == "application_credential" && id.ApplicationCredential.ID == "ac-1" && id.ApplicationCredential.Secret == "ac-secret")
		if !ok {
			js(401, map[string]any{"error": map[string]any{"code": 401}})
			return
		}
		ep := func(typ, path string) map[string]any {
			return map[string]any{"type": typ, "endpoints": []any{
				map[string]any{"interface": "public", "region": "RegionOne", "url": f.url + path},
				map[string]any{"interface": "internal", "region": "RegionOne", "url": "http://10.0.0.1/unreachable"}}}
		}
		w.Header().Set("X-Subject-Token", token)
		js(201, map[string]any{"token": map[string]any{"project": map[string]any{"name": "demo"},
			"catalog": []any{ep("compute", "/compute/v2.1"), ep("image", "/image"), ep("network", "/network"), ep("volumev3", "/volume/v3/p1")}}})
		return
	}
	if r.Header.Get("X-Auth-Token") != token {
		w.WriteHeader(401)
		return
	}
	// Settle pending transitions on each read.
	for _, s := range f.servers {
		switch s["status"] {
		case "BUILD":
			s["status"] = "ACTIVE"
			if s["name"] == f.failSrv {
				s["status"], s["fault"] = "ERROR", map[string]any{"message": "No valid host was found."}
			}
		case "POWERING_OFF":
			s["status"] = "SHUTOFF"
		case "POWERING_ON":
			s["status"] = "ACTIVE"
		}
	}
	for _, im := range f.images {
		if im["status"] == "queued" {
			im["status"] = "active"
		}
	}
	p := r.URL.Path
	switch {
	case p == "/compute/v2.1/servers/detail":
		var out []any
		for _, s := range f.servers {
			out = append(out, s)
		}
		js(200, map[string]any{"servers": out})
	case p == "/compute/v2.1/flavors" || p == "/compute/v2.1/flavors/detail":
		js(200, map[string]any{"flavors": []any{map[string]any{"id": "f1", "name": "m1.small", "vcpus": 1, "ram": 2048, "disk": 20}}})
	case p == "/image/v2/images":
		js(200, map[string]any{"images": f.images})
	case p == "/network/v2.0/networks":
		js(200, map[string]any{"networks": []any{map[string]any{"id": "n1", "name": "private", "status": "ACTIVE"}}})
	case p == "/volume/v3/p1/volumes/detail":
		js(200, map[string]any{"volumes": []any{map[string]any{"id": "v1", "name": "data", "status": "in-use", "size": 50, "attachments": []any{map[string]any{"server_id": "s1"}}}}})
	case p == "/compute/v2.1/servers" && r.Method == "POST":
		var req struct{ Server map[string]any }
		json.Unmarshal(body, &req)
		id := fmt.Sprintf("s%d", len(f.servers)+1)
		f.servers[id] = map[string]any{"id": id, "name": req.Server["name"], "status": "BUILD", "flavor": map[string]any{"original_name": "m1.small"}}
		js(202, map[string]any{"server": map[string]any{"id": id}})
	case strings.HasPrefix(p, "/compute/v2.1/servers/") && strings.HasSuffix(p, "/action"):
		s := f.servers[strings.Split(p, "/")[4]]
		var act map[string]any
		json.Unmarshal(body, &act)
		switch {
		case s == nil:
			w.WriteHeader(404)
		case act["os-stop"] == nil && hasKey(act, "os-stop"):
			if s["status"] != "ACTIVE" {
				js(409, map[string]any{"conflictingRequest": map[string]any{"message": "not active"}})
				return
			}
			s["status"] = "POWERING_OFF"
			w.WriteHeader(202)
		case hasKey(act, "os-start"):
			s["status"] = "POWERING_ON"
			w.WriteHeader(202)
		case hasKey(act, "createImage"):
			ci := act["createImage"].(map[string]any)
			f.images = append(f.images, map[string]any{"id": fmt.Sprintf("i%d", len(f.images)+1), "name": ci["name"], "status": "queued"})
			w.WriteHeader(202)
		default:
			w.WriteHeader(400)
		}
	default:
		w.WriteHeader(404)
	}
}

func hasKey(m map[string]any, k string) bool { _, ok := m[k]; return ok }

// TestSimulatedOpenStack drives every operation against the SIMULATED cloud above.
func TestSimulatedOpenStack(t *testing.T) {
	f := &fake{servers: map[string]map[string]any{
		"s1": {"id": "s1", "name": "web-1", "status": "ACTIVE", "flavor": map[string]any{"original_name": "m1.small"}, "addresses": map[string]any{"private": []any{map[string]any{"addr": "10.1.0.5"}}}},
		"s2": {"id": "s2", "name": "broken", "status": "ERROR"},
	}, images: []map[string]any{{"id": "i0", "name": "ubuntu-24.04", "status": "active"}}, failSrv: "doomed"}
	srv := httptest.NewServer(f)
	defer srv.Close()
	f.url = srv.URL
	p := New()
	p.Poll = 5 * time.Millisecond
	cn := provider.Connection{ID: "os", Config: map[string]any{"auth_url": srv.URL + "/v3", "username": "aeth", "project": "demo", "region": "RegionOne", "allow_http": true}, Secret: "pw-1"}
	providertest.Describe(t, p)
	if err := p.Health(t.Context(), cn); err != nil {
		t.Fatal(err)
	}
	bad := cn
	bad.Secret = "wrong"
	providertest.AuthRefused(t, p, bad)
	appcred := provider.Connection{ID: "os", Config: map[string]any{"auth_url": srv.URL + "/v3", "allow_http": true}, Secret: `{"application_credential_id":"ac-1","application_credential_secret":"ac-secret"}`}
	if err := p.Health(t.Context(), appcred); err != nil {
		t.Fatalf("application credential: %v", err)
	}

	providertest.Refused(t, p, cn, "openstack.set_power", map[string]any{"server": "missing", "state": "stopped"})
	providertest.Refused(t, p, cn, "openstack.set_power", map[string]any{"server": "broken", "state": "running"}) // ERROR state
	pl, _ := providertest.Cycle(t, p, cn, "openstack.set_power", map[string]any{"server": "web-1", "state": "stopped"}, provider.Verified)
	if pl.Facts["previous_status"] != "ACTIVE" || len(pl.Warnings) != 1 {
		t.Fatalf("plan %+v", pl)
	}
	if pl := providertest.Plan(t, p, cn, "openstack.set_power", map[string]any{"server": "web-1", "state": "stopped"}); !pl.Noop {
		t.Fatal("stopped server is not a noop")
	}
	providertest.Cycle(t, p, cn, "openstack.create_image", map[string]any{"server": "web-1", "image_name": "web-1-before-upgrade"}, provider.Verified)
	providertest.Cycle(t, p, cn, "openstack.set_power", map[string]any{"server": "web-1", "state": "running"}, provider.Verified)

	providertest.Refused(t, p, cn, "openstack.create_server", map[string]any{"name": "web-2", "flavor": "m9.huge", "image": "ubuntu-24.04", "network": "private"})
	providertest.Cycle(t, p, cn, "openstack.create_server", map[string]any{"name": "web-2", "flavor": "m1.small", "image": "ubuntu-24.04", "network": "private"}, provider.Verified)
	if pl := providertest.Plan(t, p, cn, "openstack.create_server", map[string]any{"name": "web-2", "flavor": "m1.small", "image": "ubuntu-24.04", "network": "private"}); !pl.Noop {
		t.Fatal("existing server is not a noop")
	}
	// A server that fails to build reports Nova's fault.
	if _, err := p.Apply(t.Context(), cn, provider.ChangeRequest{Operation: "openstack.create_server", Params: map[string]any{"name": "doomed", "flavor": "m1.small", "image": "ubuntu-24.04", "network": "private"}}); err == nil || !strings.Contains(err.Error(), "No valid host") {
		t.Fatalf("failed build: %v", err)
	}

	_, n := providertest.Discover(t, p, cn)
	if n["openstack.project"] != 1 || n["openstack.server"] != 4 || n["openstack.flavor"] != 1 || n["openstack.image"] != 2 || n["openstack.network"] != 1 || n["openstack.volume"] != 1 {
		t.Fatalf("discovery %v", n)
	}
}
