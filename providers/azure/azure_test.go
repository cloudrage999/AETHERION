package azure

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

const (
	tenant = "11111111-1111-1111-1111-111111111111"
	app    = "22222222-2222-2222-2222-222222222222"
	sub    = "33333333-3333-3333-3333-333333333333"
)

// fake is a SIMULATED Microsoft Entra token endpoint and Azure Resource Manager: the documented
// paths and api-versions, bearer tokens, nextLink paging and long-running operations through
// Azure-AsyncOperation. It is not Azure.
type fake struct {
	mu    sync.Mutex
	url   string
	power map[string]string // vm -> PowerState
	snaps map[string]map[string]any
	ops   map[string]int // async op -> polls left
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	js := func(code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(v)
	}
	body, _ := io.ReadAll(r.Body)
	if r.URL.Path == "/"+tenant+"/oauth2/v2.0/token" {
		f2, _ := url.ParseQuery(string(body))
		if f2.Get("client_id") != app || f2.Get("client_secret") != "s3cret" || f2.Get("grant_type") != "client_credentials" || f2.Get("scope") != "https://management.azure.com/.default" {
			js(401, map[string]any{"error": "invalid_client"})
			return
		}
		js(200, map[string]any{"access_token": "arm-token", "token_type": "Bearer", "expires_in": 3599})
		return
	}
	if r.Header.Get("Authorization") != "Bearer arm-token" {
		js(401, map[string]any{"error": map[string]any{"code": "InvalidAuthenticationToken"}})
		return
	}
	if r.URL.Query().Get("api-version") == "" {
		js(400, map[string]any{"error": map[string]any{"code": "MissingApiVersionParameter"}})
		return
	}
	s := "/subscriptions/" + sub
	rg := s + "/resourceGroups/app-rg"
	vmID := func(n string) string { return rg + "/providers/Microsoft.Compute/virtualMachines/" + n }
	p := r.URL.Path
	asyncOp := func() {
		id := "op" + string(rune('a'+len(f.ops)))
		f.ops[id] = 1
		w.Header().Set("Azure-AsyncOperation", f.url+"/subscriptions/"+sub+"/providers/Microsoft.Compute/locations/westeurope/operations/"+id+"?api-version=2024-07-01")
		w.WriteHeader(202)
	}
	switch {
	case p == s:
		js(200, map[string]any{"subscriptionId": sub, "state": "Enabled"})
	case p == s+"/resourcegroups":
		js(200, map[string]any{"value": []any{map[string]any{"id": rg, "name": "app-rg", "location": "westeurope"}}})
	case p == s+"/providers/Microsoft.Compute/virtualMachines":
		if r.URL.Query().Get("page") == "" { // first page links to a second one
			js(200, map[string]any{"value": []any{map[string]any{"id": vmID("web-1"), "name": "web-1", "location": "westeurope",
				"properties": map[string]any{"hardwareProfile": map[string]any{"vmSize": "Standard_B2s"}, "provisioningState": "Succeeded",
					"storageProfile": map[string]any{"osDisk": map[string]any{"managedDisk": map[string]any{"id": rg + "/providers/Microsoft.Compute/disks/web-1-os"}}}}}},
				"nextLink": f.url + p + "?api-version=2024-07-01&page=2"})
			return
		}
		js(200, map[string]any{"value": []any{map[string]any{"id": vmID("batch"), "name": "batch", "location": "westeurope"}}})
	case strings.HasPrefix(p, rg+"/providers/Microsoft.Compute/virtualMachines/"):
		rest := strings.TrimPrefix(p, rg+"/providers/Microsoft.Compute/virtualMachines/")
		name, action, _ := strings.Cut(rest, "/")
		if _, ok := f.power[name]; !ok {
			js(404, map[string]any{"error": map[string]any{"code": "ResourceNotFound"}})
			return
		}
		switch {
		case action == "instanceView":
			js(200, map[string]any{"statuses": []any{map[string]any{"code": "ProvisioningState/succeeded"}, map[string]any{"code": "PowerState/" + f.power[name]}}})
		case r.Method == "POST" && action == "start":
			f.power[name] = "running"
			asyncOp()
		case r.Method == "POST" && action == "deallocate":
			f.power[name] = "deallocated"
			asyncOp()
		case r.Method == "POST" && action == "powerOff":
			f.power[name] = "stopped"
			asyncOp()
		default:
			w.WriteHeader(405)
		}
	case strings.Contains(p, "/operations/"):
		id := p[strings.LastIndex(p, "/")+1:]
		if f.ops[id] > 0 {
			f.ops[id]--
			js(200, map[string]any{"status": "InProgress"})
			return
		}
		js(200, map[string]any{"status": "Succeeded"})
	case p == s+"/providers/Microsoft.Compute/disks":
		js(200, map[string]any{"value": []any{map[string]any{"id": rg + "/providers/Microsoft.Compute/disks/web-1-os", "name": "web-1-os", "location": "westeurope",
			"properties": map[string]any{"diskSizeGB": 64, "diskState": "Attached", "encryption": map[string]any{"type": "EncryptionAtRestWithPlatformKey"}}}}})
	case p == rg+"/providers/Microsoft.Compute/disks/web-1-os":
		js(200, map[string]any{"id": p, "name": "web-1-os", "location": "westeurope"})
	case strings.HasPrefix(p, rg+"/providers/Microsoft.Compute/disks/"):
		js(404, map[string]any{"error": map[string]any{"code": "ResourceNotFound"}})
	case strings.HasPrefix(p, rg+"/providers/Microsoft.Compute/snapshots/"):
		name := p[strings.LastIndex(p, "/")+1:]
		switch r.Method {
		case "GET":
			sn, ok := f.snaps[name]
			if !ok {
				js(404, map[string]any{"error": map[string]any{"code": "ResourceNotFound"}})
				return
			}
			js(200, sn)
		case "PUT":
			var req map[string]any
			json.Unmarshal(body, &req)
			src := req["properties"].(map[string]any)["creationData"].(map[string]any)["sourceResourceId"]
			f.snaps[name] = map[string]any{"id": p, "name": name, "properties": map[string]any{"provisioningState": "Succeeded", "creationData": map[string]any{"createOption": "Copy", "sourceResourceId": src}}}
			asyncOp()
		}
	case p == s+"/providers/Microsoft.Network/virtualNetworks":
		js(200, map[string]any{"value": []any{map[string]any{"id": rg + "/providers/Microsoft.Network/virtualNetworks/app-vnet", "name": "app-vnet", "location": "westeurope",
			"properties": map[string]any{"addressSpace": map[string]any{"addressPrefixes": []any{"10.20.0.0/16"}}}}}})
	default:
		js(404, map[string]any{"error": map[string]any{"code": "NotFound", "message": p}})
	}
}

// TestSimulatedAzure drives every operation against the SIMULATED Entra and ARM above.
func TestSimulatedAzure(t *testing.T) {
	f := &fake{power: map[string]string{"web-1": "running", "batch": "deallocated"}, snaps: map[string]map[string]any{}, ops: map[string]int{}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	f.url = srv.URL
	p := New()
	p.Poll = 5 * time.Millisecond
	cn := provider.Connection{ID: "az", Config: map[string]any{"tenant_id": tenant, "client_id": app, "subscription_id": sub,
		"authority_host": srv.URL, "resource_manager": srv.URL, "allow_http": true}, Secret: "s3cret"}
	providertest.Describe(t, p)
	if err := p.Health(t.Context(), cn); err != nil {
		t.Fatal(err)
	}
	bad := cn
	bad.Secret = "wrong"
	providertest.AuthRefused(t, p, bad)
	limited := provider.Connection{ID: "az", Config: map[string]any{"tenant_id": tenant, "client_id": app, "subscription_id": sub,
		"authority_host": srv.URL, "resource_manager": srv.URL, "allow_http": true, "resource_groups": []any{"other-rg"}}, Secret: "s3cret"}
	providertest.Refused(t, p, limited, "azure.set_vm_power", map[string]any{"resource_group": "app-rg", "vm": "web-1", "state": "deallocated"})
	providertest.Refused(t, p, cn, "azure.set_vm_power", map[string]any{"resource_group": "app-rg", "vm": "nope", "state": "running"})

	pl, _ := providertest.Cycle(t, p, cn, "azure.set_vm_power", map[string]any{"resource_group": "app-rg", "vm": "web-1", "state": "deallocated"}, provider.Verified)
	if pl.Facts["previous_state"] != "running" || len(pl.Warnings) != 1 {
		t.Fatalf("plan %+v", pl)
	}
	if pl := providertest.Plan(t, p, cn, "azure.set_vm_power", map[string]any{"resource_group": "app-rg", "vm": "web-1", "state": "stopped"}); len(pl.Warnings) != 1 || !strings.Contains(pl.Warnings[0], "billed") {
		t.Fatalf("power-off billing not flagged: %+v", pl)
	}
	providertest.Cycle(t, p, cn, "azure.set_vm_power", map[string]any{"resource_group": "app-rg", "vm": "web-1", "state": "running"}, provider.Verified)

	providertest.Refused(t, p, cn, "azure.create_disk_snapshot", map[string]any{"resource_group": "app-rg", "disk": "missing", "name": "s1"})
	providertest.Cycle(t, p, cn, "azure.create_disk_snapshot", map[string]any{"resource_group": "app-rg", "disk": "web-1-os", "name": "web-1-os-before-patch"}, provider.Verified)
	if pl := providertest.Plan(t, p, cn, "azure.create_disk_snapshot", map[string]any{"resource_group": "app-rg", "disk": "web-1-os", "name": "web-1-os-before-patch"}); !pl.Noop {
		t.Fatal("existing snapshot is not a noop")
	}

	_, n := providertest.Discover(t, p, cn)
	if n["azure.subscription"] != 1 || n["azure.resource_group"] != 1 || n["azure.vm"] != 2 || n["azure.disk"] != 1 || n["azure.vnet"] != 1 {
		t.Fatalf("discovery %v (nextLink paging must find both VMs)", n)
	}
}
