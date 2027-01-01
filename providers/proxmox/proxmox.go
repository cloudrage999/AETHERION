// Package proxmox is the first-party provider for Proxmox VE (CAP-INT-007) through its REST API
// (/api2/json) with an API token: discovery of nodes, virtual machines, containers, templates and
// storage, power control, snapshots and clones from templates. Every change is a Proxmox task
// (UPID) that is followed to its exit status, and verification reads the guest back.
package proxmox

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/restclient"
)

// Name is the provider identifier.
const Name = "proxmox"

// Provider implements provider.Provider for Proxmox VE.
type Provider struct {
	// Poll is the task polling interval (tests shorten it).
	Poll time.Duration
}

// New returns a provider.
func New() *Provider { return &Provider{Poll: 2 * time.Second} }

const api = "/api2/json"

var (
	tokenRe = regexp.MustCompile(`^[A-Za-z0-9._-]+@[A-Za-z0-9._-]+![A-Za-z0-9._-]+$`)
	snapRe  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{1,39}$`)
	vmName  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$`)
)

func client(cn provider.Connection) (*restclient.Client, error) {
	c, err := restclient.New(provider.StringParam(cn.Config, "url"), provider.BoolParam(cn.Config, "allow_http", false))
	if err != nil {
		return nil, err
	}
	if err := c.TLS(provider.StringParam(cn.Config, "ca_cert"), provider.StringParam(cn.Config, "tls_server_name")); err != nil {
		return nil, err
	}
	tid := provider.StringParam(cn.Config, "token_id")
	if !tokenRe.MatchString(tid) {
		return nil, provider.Permanent("token_id must be USER@REALM!TOKENID, such as aetherion@pve!automation", nil)
	}
	if cn.Secret == "" {
		return nil, provider.WithCode(provider.Permanent("the secret must be the API token's secret", nil), provider.CodeAuth)
	}
	c.Header = map[string]string{"Authorization": "PVEAPIToken=" + tid + "=" + cn.Secret}
	return c, nil
}

// get reads {"data": ...} into out; it returns false on 404.
func get(ctx context.Context, c *restclient.Client, path string, out any) (bool, error) {
	var env struct {
		Data json.RawMessage `json:"data"`
	}
	code, err := c.Do(ctx, "GET", api+path, nil, &env)
	if err != nil || code == 404 {
		return false, err
	}
	if out != nil && len(env.Data) > 0 && string(env.Data) != "null" {
		if err := json.Unmarshal(env.Data, out); err != nil {
			return false, provider.Transient("unreadable Proxmox response for "+path, err)
		}
	}
	return true, nil
}

// post sends a form and returns the task id Proxmox answers with.
func post(ctx context.Context, c *restclient.Client, method, path string, form url.Values) (string, error) {
	var body []byte
	if form != nil {
		body = []byte(form.Encode())
	}
	code, b, err := c.Raw(ctx, method, api+path, body, "application/x-www-form-urlencoded")
	if err != nil {
		return "", err
	}
	if code == 404 {
		return "", provider.WithCode(provider.Business("Proxmox answered 404 for %s", path), provider.CodeNotFound)
	}
	var env struct {
		Data any `json:"data"`
	}
	_ = json.Unmarshal(b, &env)
	s, _ := env.Data.(string)
	return s, nil
}

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	vmid := provider.ParamSpec{Name: "vmid", Type: "int", Required: true, Description: "Guest id"}
	return provider.Capabilities{
		Name: Name, DisplayName: "Proxmox VE", Category: "virtualization", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"SIMULATED Proxmox VE 8 API only; never run against a real Proxmox host"},
		Discover:       provider.Supported,
		Config: []provider.ParamSpec{{Name: "url", Type: "string", Required: true, Description: "https://pve.example:8006"},
			{Name: "token_id", Type: "string", Required: true, Description: "USER@REALM!TOKENID"}, {Name: "ca_cert", Type: "string"},
			{Name: "tls_server_name", Type: "string"}, {Name: "allow_http", Type: "bool", Default: false},
			{Name: "nodes", Type: "string_list", Description: "Limit changes to guests on these nodes"}},
		SecretHint: "The API token's secret (a UUID), stored as a secret reference. Give the token only the privileges its operations need (VM.PowerMgmt, VM.Snapshot, VM.Clone, Datastore.AllocateSpace).",
		Operations: []provider.OperationSpec{
			{Name: "proxmox.set_power", Title: "Start or stop a guest", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "running starts the guest; stopped shuts it down through the guest OS (graceful, default) or stops it hard.",
				Rollback:    "proxmox.set_power with the previous state from the plan",
				Undo:        provider.UndoBy("proxmox.set_power", "vmid", "state=$fact:previous_status"),
				Params: []provider.ParamSpec{vmid, {Name: "state", Type: "string", Required: true, Enum: []string{"running", "stopped"}},
					{Name: "graceful", Type: "bool", Default: true}, {Name: "timeout_s", Type: "int", Default: 180}}},
			{Name: "proxmox.create_snapshot", Title: "Snapshot a guest", Support: provider.Supported, BaseRisk: "low", Idempotent: true, PlanExact: true,
				Description: "Takes a named snapshot, optionally with RAM state (VMs only).", Rollback: "proxmox.delete_snapshot",
				Undo:   provider.UndoBy("proxmox.delete_snapshot", "vmid", "name"),
				Params: []provider.ParamSpec{vmid, {Name: "name", Type: "string", Required: true}, {Name: "description", Type: "string"}, {Name: "include_ram", Type: "bool", Default: false}}},
			{Name: "proxmox.delete_snapshot", Title: "Delete a snapshot", Support: provider.Supported, BaseRisk: "high", Destructive: true, Idempotent: true, PlanExact: true,
				Description: "Deletes a named snapshot. The point in time it kept is lost.", Rollback: "none: a deleted snapshot cannot be recreated",
				Params: []provider.ParamSpec{vmid, {Name: "name", Type: "string", Required: true}}},
			{Name: "proxmox.clone_template", Title: "Create a VM from a template", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "Clones a template into a new, stopped VM with the given name (full clone by default). An existing VM with that name makes this a no-op.",
				Rollback:    "delete the clone in Proxmox",
				Params: []provider.ParamSpec{{Name: "template_vmid", Type: "int", Required: true}, {Name: "name", Type: "string", Required: true},
					{Name: "full", Type: "bool", Default: true}, {Name: "target_node", Type: "string"}, {Name: "storage", Type: "string"}}},
		},
		Limitations: []string{"Built against the documented Proxmox VE 8 API and tested only against a SIMULATED server: no real Proxmox host has been used.",
			"Guests are never deleted; snapshot rollback, migration, backups (vzdump), firewall and SDN are not managed.",
			"Snapshots with RAM state and clones to another node depend on storage support, which the simulated server does not model."},
		CatalogIDs: []string{"CAP-INT-007"},
	}
}

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := client(provider.Connection{Config: m, Secret: "x"})
	return err
}

// Health reads the version with the token.
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	c, err := client(cn)
	if err != nil {
		return err
	}
	var v struct {
		Version string `json:"version"`
	}
	ok, err := get(ctx, c, "/version", &v)
	if err != nil {
		return err
	}
	if !ok || v.Version == "" {
		return provider.Permanent("no Proxmox VE API at this URL", nil)
	}
	return nil
}

// guest is one entry of /cluster/resources?type=vm.
type guest struct {
	ID       string  `json:"id"`
	VMID     int     `json:"vmid"`
	Name     string  `json:"name"`
	Node     string  `json:"node"`
	Status   string  `json:"status"`
	Type     string  `json:"type"` // qemu | lxc
	Template int     `json:"template"`
	MaxMem   int64   `json:"maxmem"`
	MaxCPU   float64 `json:"maxcpu"`
	MaxDisk  int64   `json:"maxdisk"`
	Lock     string  `json:"lock"`
	Tags     string  `json:"tags"`
}

func guests(ctx context.Context, c *restclient.Client) ([]guest, error) {
	var gs []guest
	_, err := get(ctx, c, "/cluster/resources?type=vm", &gs)
	return gs, err
}

func findGuest(ctx context.Context, c *restclient.Client, vmid int) (*guest, error) {
	gs, err := guests(ctx, c)
	if err != nil {
		return nil, err
	}
	for i := range gs {
		if gs[i].VMID == vmid {
			return &gs[i], nil
		}
	}
	return nil, nil
}

func (g guest) path() string {
	return "/nodes/" + url.PathEscape(g.Node) + "/" + g.Type + "/" + strconv.Itoa(g.VMID)
}

// Discover reads nodes, guests and storage.
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	c, err := client(cn)
	if err != nil {
		return nil, err
	}
	var v struct {
		Version string `json:"version"`
		Release string `json:"release"`
	}
	if _, err := get(ctx, c, "/version", &v); err != nil {
		return nil, err
	}
	u, _ := url.Parse(c.Base)
	root := "proxmox://" + u.Host
	o := &provider.Observation{ObservedAt: time.Now().UTC()}
	rel := func(a, b, t string) {
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: a, DstRef: b, Type: t, Method: provider.MethodObservedConfig, Confidence: 1})
	}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "proxmox.cluster", Name: u.Host, ProviderRef: root, Attrs: map[string]any{"version": v.Version, "release": v.Release}})
	var nodes []struct {
		Node   string  `json:"node"`
		Status string  `json:"status"`
		CPU    float64 `json:"cpu"`
		MaxCPU int     `json:"maxcpu"`
		Mem    int64   `json:"mem"`
		MaxMem int64   `json:"maxmem"`
		Uptime int64   `json:"uptime"`
	}
	if _, err := get(ctx, c, "/nodes", &nodes); err != nil {
		return nil, err
	}
	for _, n := range nodes {
		ref := root + "/node/" + n.Node
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "proxmox.node", Name: n.Node, ProviderRef: ref,
			Attrs:         map[string]any{"cpus": n.MaxCPU, "memory_bytes": n.MaxMem},
			ObservedState: map[string]any{"status": n.Status, "cpu_load": n.CPU, "memory_used_bytes": n.Mem, "uptime_s": n.Uptime}})
		rel(root, ref, "contains")
	}
	gs, err := guests(ctx, c)
	if err != nil {
		return nil, err
	}
	for _, g := range gs {
		typ := "proxmox.vm"
		if g.Type == "lxc" {
			typ = "proxmox.container"
		}
		if g.Template == 1 {
			typ = "proxmox.template"
		}
		ref := root + "/guest/" + strconv.Itoa(g.VMID)
		o.Entities = append(o.Entities, provider.EntityObservation{Type: typ, Name: g.Name, ProviderRef: ref,
			Attrs:         map[string]any{"vmid": g.VMID, "node": g.Node, "cpus": g.MaxCPU, "memory_bytes": g.MaxMem, "disk_bytes": g.MaxDisk, "tags": splitTags(g.Tags)},
			ObservedState: map[string]any{"status": g.Status, "lock": g.Lock}})
		rel(root+"/node/"+g.Node, ref, "hosts")
	}
	var stor []map[string]any
	if _, err := get(ctx, c, "/cluster/resources?type=storage", &stor); err != nil {
		return nil, err
	}
	for _, s := range stor {
		name, node := fmt.Sprint(s["storage"]), fmt.Sprint(s["node"])
		ref := root + "/storage/" + node + "/" + name
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "proxmox.storage", Name: name + "@" + node, ProviderRef: ref,
			Attrs:         map[string]any{"type": s["plugintype"], "shared": num(s["shared"]) == 1, "capacity_bytes": num(s["maxdisk"])},
			ObservedState: map[string]any{"status": s["status"], "used_bytes": num(s["disk"])}})
		rel(root+"/node/"+node, ref, "contains")
	}
	o.Coverage = map[string]any{"nodes": len(nodes), "guests": len(gs), "storage": len(stor)}
	return o, nil
}

func num(v any) int64 {
	switch x := v.(type) {
	case float64:
		return int64(x)
	case string:
		n, _ := strconv.ParseInt(x, 10, 64)
		return n
	}
	return 0
}

func splitTags(s string) []string {
	var out []string
	for _, t := range strings.FieldsFunc(s, func(r rune) bool { return r == ';' || r == ',' || r == ' ' }) {
		out = append(out, t)
	}
	return out
}
