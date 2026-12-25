package proxmox

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/providertest"
)

// fake is a SIMULATED Proxmox VE 8 API: the documented paths, form-encoded bodies, the token
// header, and changes as tasks (UPIDs) that finish on the next status read. It is not Proxmox.
type fake struct {
	mu     sync.Mutex
	guests map[int]*guest
	snaps  map[int][]snapshot
	tasks  map[string]string // upid -> exit status
	failOn string            // snapshot name whose task fails
	posts  []string
}

func newFake() *fake {
	return &fake{guests: map[int]*guest{
		100:  {ID: "qemu/100", VMID: 100, Name: "web-1", Node: "pve1", Status: "running", Type: "qemu", MaxMem: 4 << 30, MaxCPU: 2},
		101:  {ID: "lxc/101", VMID: 101, Name: "dns", Node: "pve2", Status: "stopped", Type: "lxc", MaxMem: 512 << 20, MaxCPU: 1},
		102:  {ID: "qemu/102", VMID: 102, Name: "db-1", Node: "pve1", Status: "running", Type: "qemu", Lock: "backup"},
		9000: {ID: "qemu/9000", VMID: 9000, Name: "debian-12", Node: "pve1", Status: "stopped", Type: "qemu", Template: 1},
	}, snaps: map[int][]snapshot{}, tasks: map[string]string{}, failOn: "will-fail"}
}

func (f *fake) task(node, what, exit string) string {
	upid := fmt.Sprintf("UPID:%s:%08X:%s:root@pam!aeth:", node, len(f.tasks)+1, what)
	f.tasks[upid] = exit
	return upid
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "PVEAPIToken=aeth@pve!automation=11111111-2222-3333-4444-555555555555" {
		w.WriteHeader(401)
		return
	}
	data := func(v any) { json.NewEncoder(w).Encode(map[string]any{"data": v}) }
	body, _ := io.ReadAll(r.Body)
	form, _ := url.ParseQuery(string(body))
	if r.Method != "GET" && len(body) > 0 && r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
		w.WriteHeader(415)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/api2/json")
	parts := strings.Split(strings.Trim(path, "/"), "/")
	switch {
	case path == "/version":
		data(map[string]any{"version": "8.3.2", "release": "8.3"})
	case path == "/nodes":
		data([]any{map[string]any{"node": "pve1", "status": "online", "maxcpu": 16, "maxmem": 64 << 30, "cpu": 0.12}, map[string]any{"node": "pve2", "status": "online", "maxcpu": 8}})
	case path == "/cluster/resources" && r.URL.Query().Get("type") == "vm":
		var out []any
		for _, g := range f.guests {
			out = append(out, g)
		}
		data(out)
	case path == "/cluster/resources" && r.URL.Query().Get("type") == "storage":
		data([]any{map[string]any{"storage": "local-lvm", "node": "pve1", "status": "available", "plugintype": "lvmthin", "disk": 10 << 30, "maxdisk": 500 << 30, "shared": 0}})
	case path == "/cluster/nextid":
		next := 103
		for f.guests[next] != nil {
			next++
		}
		data(strconv.Itoa(next))
	case len(parts) == 5 && parts[2] == "tasks" && parts[4] == "status":
		upid, _ := url.PathUnescape(parts[3])
		exit, ok := f.tasks[upid]
		if !ok {
			w.WriteHeader(404)
			return
		}
		data(map[string]any{"status": "stopped", "exitstatus": exit})
	case len(parts) >= 4 && parts[0] == "nodes":
		id, _ := strconv.Atoi(parts[3])
		g := f.guests[id]
		if g == nil || g.Node != parts[1] || g.Type != parts[2] {
			w.WriteHeader(404)
			return
		}
		rest := strings.Join(parts[4:], "/")
		f.posts = append(f.posts, r.Method+" "+rest)
		switch {
		case r.Method == "POST" && strings.HasPrefix(rest, "status/"):
			switch rest {
			case "status/start":
				g.Status = "running"
			case "status/stop", "status/shutdown":
				g.Status = "stopped"
			}
			data(f.task(g.Node, "qm"+strings.TrimPrefix(rest, "status/"), "OK"))
		case r.Method == "GET" && rest == "snapshot":
			out := []any{map[string]any{"name": "current", "description": "You are here!"}}
			for _, s := range f.snaps[id] {
				out = append(out, s)
			}
			data(out)
		case r.Method == "POST" && rest == "snapshot":
			name := form.Get("snapname")
			if name == f.failOn {
				data(f.task(g.Node, "qmsnapshot", "snapshot feature is not available"))
				return
			}
			f.snaps[id] = append(f.snaps[id], snapshot{Name: name, Description: form.Get("description"), SnapTime: time.Now().Unix()})
			data(f.task(g.Node, "qmsnapshot", "OK"))
		case r.Method == "DELETE" && strings.HasPrefix(rest, "snapshot/"):
			name := strings.TrimPrefix(rest, "snapshot/")
			var keep []snapshot
			for _, s := range f.snaps[id] {
				if s.Name != name {
					keep = append(keep, s)
				}
			}
			f.snaps[id] = keep
			data(f.task(g.Node, "qmdelsnapshot", "OK"))
		case r.Method == "POST" && rest == "clone":
			if g.Template != 1 {
				w.WriteHeader(500)
				return
			}
			nid, _ := strconv.Atoi(form.Get("newid"))
			node := g.Node
			if t := form.Get("target"); t != "" {
				node = t
			}
			f.guests[nid] = &guest{ID: fmt.Sprintf("qemu/%d", nid), VMID: nid, Name: form.Get("name"), Node: node, Status: "stopped", Type: "qemu"}
			data(f.task(g.Node, "qmclone", "OK"))
		default:
			w.WriteHeader(501)
		}
	default:
		w.WriteHeader(404)
	}
}

func conn(u string) provider.Connection {
	return provider.Connection{ID: "pve", Config: map[string]any{"url": u, "allow_http": true, "token_id": "aeth@pve!automation"}, Secret: "11111111-2222-3333-4444-555555555555"}
}

// TestSimulatedProxmox drives every operation against the SIMULATED API above.
func TestSimulatedProxmox(t *testing.T) {
	f := newFake()
	srv := httptest.NewServer(f)
	defer srv.Close()
	p := New()
	p.Poll = 10 * time.Millisecond
	cn := conn(srv.URL)
	providertest.Describe(t, p)
	if err := p.Health(t.Context(), cn); err != nil {
		t.Fatal(err)
	}
	bad := cn
	bad.Secret = "wrong"
	providertest.AuthRefused(t, p, bad)
	if err := p.ValidateConfig(map[string]any{"url": srv.URL, "allow_http": true, "token_id": "no-realm"}); err == nil {
		t.Fatal("a malformed token id was accepted")
	}

	providertest.Refused(t, p, cn, "proxmox.set_power", map[string]any{"vmid": 999, "state": "stopped"})  // missing
	providertest.Refused(t, p, cn, "proxmox.set_power", map[string]any{"vmid": 9000, "state": "running"}) // template
	providertest.Refused(t, p, cn, "proxmox.set_power", map[string]any{"vmid": 102, "state": "stopped"})  // locked by a backup
	limited := cn
	limited.Config = map[string]any{"url": srv.URL, "allow_http": true, "token_id": "aeth@pve!automation", "nodes": []any{"pve2"}}
	providertest.Refused(t, p, limited, "proxmox.set_power", map[string]any{"vmid": 100, "state": "stopped"}) // other node

	pl, _ := providertest.Cycle(t, p, cn, "proxmox.set_power", map[string]any{"vmid": 100, "state": "stopped"}, provider.Verified)
	if pl.Facts["previous_status"] != "running" || len(pl.Warnings) != 1 {
		t.Fatalf("plan %+v", pl)
	}
	if f.posts[len(f.posts)-1] != "POST status/shutdown" {
		t.Fatalf("graceful stop used %v", f.posts)
	}
	if pl := providertest.Plan(t, p, cn, "proxmox.set_power", map[string]any{"vmid": 100, "state": "stopped"}); !pl.Noop {
		t.Fatal("stopped guest is not a noop")
	}
	providertest.Cycle(t, p, cn, "proxmox.set_power", map[string]any{"vmid": 101, "state": "running"}, provider.Verified)

	providertest.Refused(t, p, cn, "proxmox.create_snapshot", map[string]any{"vmid": 100, "name": "current"})
	providertest.Refused(t, p, cn, "proxmox.create_snapshot", map[string]any{"vmid": 101, "name": "with-ram", "include_ram": true}) // container
	providertest.Cycle(t, p, cn, "proxmox.create_snapshot", map[string]any{"vmid": 100, "name": "before-upgrade", "description": "AETHERION"}, provider.Verified)
	if pl := providertest.Plan(t, p, cn, "proxmox.create_snapshot", map[string]any{"vmid": 100, "name": "before-upgrade"}); !pl.Noop {
		t.Fatal("existing snapshot is not a noop")
	}
	// A failed task is reported with Proxmox's own exit status.
	if _, err := p.Apply(t.Context(), cn, provider.ChangeRequest{Operation: "proxmox.create_snapshot", Params: map[string]any{"vmid": 100, "name": "will-fail"}}); err == nil || !strings.Contains(err.Error(), "snapshot feature is not available") {
		t.Fatalf("failed task: %v", err)
	}
	providertest.Cycle(t, p, cn, "proxmox.delete_snapshot", map[string]any{"vmid": 100, "name": "before-upgrade"}, provider.Verified)

	providertest.Refused(t, p, cn, "proxmox.clone_template", map[string]any{"template_vmid": 100, "name": "web-2"}) // not a template
	pl, _ = providertest.Cycle(t, p, cn, "proxmox.clone_template", map[string]any{"template_vmid": 9000, "name": "web-2", "target_node": "pve2"}, provider.Verified)
	if pl.Facts["vmid"] != "103" || f.guests[103] == nil || f.guests[103].Node != "pve2" {
		t.Fatalf("clone plan %+v", pl)
	}
	if pl := providertest.Plan(t, p, cn, "proxmox.clone_template", map[string]any{"template_vmid": 9000, "name": "web-2"}); !pl.Noop {
		t.Fatal("existing clone is not a noop")
	}

	_, n := providertest.Discover(t, p, cn)
	if n["proxmox.cluster"] != 1 || n["proxmox.node"] != 2 || n["proxmox.vm"] != 3 || n["proxmox.container"] != 1 || n["proxmox.template"] != 1 || n["proxmox.storage"] != 1 {
		t.Fatalf("discovery %v", n)
	}
}
