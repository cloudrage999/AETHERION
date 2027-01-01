// Package openstack is the first-party provider for OpenStack clouds (CAP-INT-009): Keystone v3
// authentication (password or application credential) with the service catalog, and Nova,
// Glance, Neutron and Cinder for discovery of servers, flavors, images, networks and volumes,
// server power, server snapshots to images and new servers. Every change is followed until the
// resource settles (ACTIVE, SHUTOFF, active image) or reports ERROR with its fault.
package openstack

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/restclient"
)

// Name is the provider identifier.
const Name = "openstack"

// Provider implements provider.Provider for OpenStack.
type Provider struct {
	// Poll is the status polling interval (tests shorten it).
	Poll time.Duration
}

// New returns a provider.
func New() *Provider { return &Provider{Poll: 3 * time.Second} }

// session is an authenticated token with the catalog's endpoints for one region.
type session struct {
	project   string
	endpoints map[string]string // compute, image, network, volumev3
	clients   map[string]*restclient.Client
}

func (s *session) svc(typ string) (*restclient.Client, error) {
	c, ok := s.clients[typ]
	if !ok {
		return nil, provider.Permanent("the service catalog has no "+typ+" endpoint in this region and interface", nil)
	}
	return c, nil
}

func authBody(cn provider.Connection) (map[string]any, error) {
	var sec struct {
		Password                    string `json:"password"`
		ApplicationCredentialID     string `json:"application_credential_id"`
		ApplicationCredentialSecret string `json:"application_credential_secret"`
	}
	if err := json.Unmarshal([]byte(cn.Secret), &sec); err != nil {
		sec.Password = cn.Secret // a bare password
	}
	if sec.ApplicationCredentialID != "" {
		return map[string]any{"auth": map[string]any{"identity": map[string]any{"methods": []string{"application_credential"},
			"application_credential": map[string]any{"id": sec.ApplicationCredentialID, "secret": sec.ApplicationCredentialSecret}}}}, nil
	}
	user, project := provider.StringParam(cn.Config, "username"), provider.StringParam(cn.Config, "project")
	if user == "" || project == "" || sec.Password == "" {
		return nil, provider.WithCode(provider.Permanent(`give username and project with a password secret, or an application credential secret {"application_credential_id", "application_credential_secret"}`, nil), provider.CodeAuth)
	}
	dom := provider.StringParam(cn.Config, "domain")
	if dom == "" {
		dom = "Default"
	}
	return map[string]any{"auth": map[string]any{
		"identity": map[string]any{"methods": []string{"password"}, "password": map[string]any{"user": map[string]any{"name": user, "domain": map[string]any{"name": dom}, "password": sec.Password}}},
		"scope":    map[string]any{"project": map[string]any{"name": project, "domain": map[string]any{"name": dom}}}}}, nil
}

func newClient(cn provider.Connection, base string) (*restclient.Client, error) {
	c, err := restclient.New(base, provider.BoolParam(cn.Config, "allow_http", false))
	if err != nil {
		return nil, err
	}
	return c, c.TLS(provider.StringParam(cn.Config, "ca_cert"), provider.StringParam(cn.Config, "tls_server_name"))
}

func login(ctx context.Context, cn provider.Connection) (*session, error) {
	ks, err := newClient(cn, strings.TrimSuffix(strings.TrimRight(provider.StringParam(cn.Config, "auth_url"), "/"), "/v3"))
	if err != nil {
		return nil, err
	}
	body, err := authBody(cn)
	if err != nil {
		return nil, err
	}
	code, hdr, raw, err := ks.Full(ctx, "POST", "/v3/auth/tokens", body, "application/json")
	if err != nil {
		return nil, err
	}
	if code != 201 {
		return nil, provider.WithCode(provider.Permanent(fmt.Sprintf("Keystone answered %d", code), nil), provider.CodeAuth)
	}
	tok := hdr.Get("X-Subject-Token")
	var tr struct {
		Token struct {
			Project struct {
				Name string `json:"name"`
			} `json:"project"`
			Catalog []struct {
				Type      string `json:"type"`
				Endpoints []struct {
					Interface string `json:"interface"`
					Region    string `json:"region"`
					RegionID  string `json:"region_id"`
					URL       string `json:"url"`
				} `json:"endpoints"`
			} `json:"catalog"`
		} `json:"token"`
	}
	if err := json.Unmarshal(raw, &tr); err != nil || tok == "" {
		return nil, provider.Transient("unreadable Keystone token", err)
	}
	iface := provider.StringParam(cn.Config, "interface")
	if iface == "" {
		iface = "public"
	}
	region := provider.StringParam(cn.Config, "region")
	s := &session{project: tr.Token.Project.Name, endpoints: map[string]string{}, clients: map[string]*restclient.Client{}}
	for _, svc := range tr.Token.Catalog {
		for _, e := range svc.Endpoints {
			if e.Interface == iface && (region == "" || e.Region == region || e.RegionID == region) {
				s.endpoints[svc.Type] = strings.TrimRight(e.URL, "/")
			}
		}
	}
	for typ, u := range s.endpoints {
		c, err := newClient(cn, u)
		if err != nil {
			return nil, err
		}
		c.Header = map[string]string{"X-Auth-Token": tok, "OpenStack-API-Version": "compute 2.79"}
		s.clients[typ] = c
	}
	return s, nil
}

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	srv := provider.ParamSpec{Name: "server", Type: "string", Required: true, Description: "Server name (unique in the project)"}
	return provider.Capabilities{
		Name: Name, DisplayName: "OpenStack", Category: "virtualization", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"SIMULATED Keystone v3, Nova 2.79, Glance v2, Neutron v2 and Cinder v3 only; never run against a real cloud"},
		Discover:       provider.Supported,
		Config: []provider.ParamSpec{{Name: "auth_url", Type: "string", Required: true, Description: "Keystone URL, such as https://keystone.example:5000/v3"},
			{Name: "username", Type: "string"}, {Name: "project", Type: "string"}, {Name: "domain", Type: "string", Default: "Default"},
			{Name: "region", Type: "string"}, {Name: "interface", Type: "string", Default: "public", Enum: []string{"public", "internal", "admin"}},
			{Name: "ca_cert", Type: "string"}, {Name: "tls_server_name", Type: "string"}, {Name: "allow_http", Type: "bool", Default: false}},
		SecretHint: `The user's password, or an application credential {"application_credential_id": ..., "application_credential_secret": ...} (preferred: scoped to one project, revocable), stored as a secret reference.`,
		Operations: []provider.OperationSpec{
			{Name: "openstack.set_power", Title: "Start or stop a server", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "running starts a SHUTOFF server; stopped stops an ACTIVE one. Waits for the new status.", Rollback: "openstack.set_power with the previous state",
				Undo:   []provider.Undo{{Operation: "openstack.set_power", Params: map[string]any{"server": "$param:server", "state": "$fact:previous_status"}, Values: map[string]map[string]any{"state": {"ACTIVE": "running", "SHUTOFF": "stopped"}}}},
				Params: []provider.ParamSpec{srv, {Name: "state", Type: "string", Required: true, Enum: []string{"running", "stopped"}}}},
			{Name: "openstack.create_image", Title: "Snapshot a server to an image", Support: provider.Supported, BaseRisk: "low", Idempotent: true, PlanExact: true,
				Description: "Creates a Glance image from the server and waits until it is active. An image with the name is a no-op.", Rollback: "delete the image in Glance",
				Params: []provider.ParamSpec{srv, {Name: "image_name", Type: "string", Required: true}}},
			{Name: "openstack.create_server", Title: "Create a server", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "Boots a server from an image and flavor on a network and waits for ACTIVE. An existing server with the name is a no-op.",
				Rollback:    "delete the server in Nova",
				Params: []provider.ParamSpec{{Name: "name", Type: "string", Required: true}, {Name: "flavor", Type: "string", Required: true}, {Name: "image", Type: "string", Required: true},
					{Name: "network", Type: "string", Required: true}, {Name: "key_name", Type: "string"}, {Name: "security_groups", Type: "string_list"}}},
		},
		Limitations: []string{"Built against the documented OpenStack APIs and tested only against a SIMULATED cloud: no real OpenStack has been used.",
			"Servers, images and volumes are never deleted; resize, migration, floating IPs, routers, load balancers and Heat are not managed.",
			"Discovery reads the first 1000 servers, images, networks and volumes of the project."},
		CatalogIDs: []string{"CAP-INT-009"},
	}
}

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	u, err := url.Parse(provider.StringParam(m, "auth_url"))
	if err != nil || u.Host == "" {
		return provider.Permanent("auth_url must be the Keystone URL", err)
	}
	_, err = newClient(provider.Connection{Config: m}, strings.TrimSuffix(strings.TrimRight(u.String(), "/"), "/v3"))
	return err
}

// Health authenticates and checks the compute endpoint.
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	s, err := login(ctx, cn)
	if err != nil {
		return err
	}
	_, err = s.svc("compute")
	return err
}

type server struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Status  string `json:"status"`
	Task    string `json:"OS-EXT-STS:task_state"` // what Nova is doing to it right now
	Flavor  map[string]any
	Image   any
	Fault   *struct{ Message string } `json:"fault"`
	Host    string                    `json:"OS-EXT-SRV-ATTR:host"`
	Address map[string][]struct {
		Addr string `json:"addr"`
	} `json:"addresses"`
	Created time.Time `json:"created"`
}

// maxPages bounds one list at pageSize items a page.
const maxPages, pageSize = 200, 500

// listJSON reads every page of a list by marker (the id of the last item), which Nova, Glance,
// Neutron and Cinder share. It asks until a page adds nothing new, because services may return
// fewer items than asked for, and fails rather than return part of a list: what is missing
// from a list reads as deleted, or as free to create again.
func listJSON[T any](ctx context.Context, c *restclient.Client, path, key string, out *[]T) error {
	marker := ""
	seen := map[string]bool{}
	for page := 0; page < maxPages; page++ {
		p := path + "?limit=" + strconv.Itoa(pageSize)
		if marker != "" {
			p += "&marker=" + url.QueryEscape(marker)
		}
		var raw map[string]json.RawMessage
		code, err := c.Do(ctx, "GET", p, nil, &raw)
		if err != nil {
			return err
		}
		if code != 200 {
			return provider.Business("%s answered %d", path, code)
		}
		var items []json.RawMessage
		if v, ok := raw[key]; ok {
			if err := json.Unmarshal(v, &items); err != nil {
				return provider.Transient("unreadable response", err)
			}
		}
		added := false
		for _, it := range items {
			var id struct {
				ID string `json:"id"`
			}
			var v T
			if err := errors.Join(json.Unmarshal(it, &id), json.Unmarshal(it, &v)); err != nil {
				return provider.Transient("unreadable response", err)
			}
			if seen[id.ID] { // a service that ignores the marker repeats the first page
				continue
			}
			seen[id.ID], added, marker = true, true, id.ID
			*out = append(*out, v)
		}
		if !added {
			return nil
		}
	}
	return provider.Business("more than %d items under %s", maxPages*pageSize, path)
}

func servers(ctx context.Context, s *session) ([]server, error) {
	c, err := s.svc("compute")
	if err != nil {
		return nil, err
	}
	var out []server
	err = listJSON(ctx, c, "/servers/detail", "servers", &out)
	return out, err
}

func findServer(ctx context.Context, s *session, name string) (*server, error) {
	all, err := servers(ctx, s)
	if err != nil {
		return nil, err
	}
	var hit *server
	for i := range all {
		if all[i].Name == name {
			if hit != nil {
				return nil, provider.WithCode(provider.Business("more than one server is named %s", name), provider.CodeConflict)
			}
			hit = &all[i]
		}
	}
	return hit, nil
}

type named struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status"`
}

// find resolves a name (or id) in a list.
func find(items []named, key string) *named {
	for i := range items {
		if items[i].ID == key || items[i].Name == key {
			return &items[i]
		}
	}
	return nil
}

func (s *session) images(ctx context.Context) ([]named, error) {
	c, err := s.svc("image")
	if err != nil {
		return nil, err
	}
	var out []named
	err = listJSON(ctx, c, "/v2/images", "images", &out)
	return out, err
}

// Discover reads the project's servers, flavors, images, networks and volumes.
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	s, err := login(ctx, cn)
	if err != nil {
		return nil, err
	}
	u, _ := url.Parse(provider.StringParam(cn.Config, "auth_url"))
	root := "openstack://" + u.Host + "/" + s.project
	o := &provider.Observation{ObservedAt: time.Now().UTC()}
	rel := func(a, b, t string) {
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: a, DstRef: b, Type: t, Method: provider.MethodObservedConfig, Confidence: 1})
	}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "openstack.project", Name: s.project, ProviderRef: root, Attrs: map[string]any{"services": len(s.endpoints)}})
	cov := map[string]any{}
	srvs, err := servers(ctx, s)
	if err != nil {
		return nil, err
	}
	for _, v := range srvs {
		ref := root + "/server/" + v.ID
		addrs := []string{}
		for net, as := range v.Address {
			for _, a := range as {
				addrs = append(addrs, net+":"+a.Addr)
			}
		}
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "openstack.server", Name: v.Name, ProviderRef: ref,
			Attrs: map[string]any{"id": v.ID, "flavor": v.Flavor["original_name"], "addresses": addrs}, ObservedState: map[string]any{"status": v.Status}})
		rel(root, ref, "contains")
	}
	cov["servers"] = len(srvs)
	c, _ := s.svc("compute")
	var flavors []struct {
		ID    string `json:"id"`
		Name  string `json:"name"`
		VCPUs int    `json:"vcpus"`
		RAM   int    `json:"ram"`
		Disk  int    `json:"disk"`
	}
	if err := listJSON(ctx, c, "/flavors/detail", "flavors", &flavors); err != nil {
		return nil, err
	}
	for _, f := range flavors {
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "openstack.flavor", Name: f.Name, ProviderRef: root + "/flavor/" + f.ID,
			Attrs: map[string]any{"vcpus": f.VCPUs, "ram_mb": f.RAM, "disk_gb": f.Disk}})
	}
	if imgs, err := s.images(ctx); err == nil {
		for _, im := range imgs {
			o.Entities = append(o.Entities, provider.EntityObservation{Type: "openstack.image", Name: im.Name, ProviderRef: root + "/image/" + im.ID, ObservedState: map[string]any{"status": im.Status}})
		}
		cov["images"] = len(imgs)
	} else {
		o.NotRead("images: "+err.Error(), provider.Scope{Type: "openstack.image"})
	}
	if nc, err := s.svc("network"); err == nil {
		var nets []named
		if err := listJSON(ctx, nc, "/v2.0/networks", "networks", &nets); err != nil {
			return nil, err
		}
		for _, n := range nets {
			ref := root + "/network/" + n.ID
			o.Entities = append(o.Entities, provider.EntityObservation{Type: "openstack.network", Name: n.Name, ProviderRef: ref, ObservedState: map[string]any{"status": n.Status}})
			rel(root, ref, "contains")
		}
		cov["networks"] = len(nets)
	} else {
		o.NotRead(err.Error(), provider.Scope{Type: "openstack.network"})
	}
	if vc, err := s.svc("volumev3"); err == nil {
		var vols []struct {
			ID          string `json:"id"`
			Name        string `json:"name"`
			Status      string `json:"status"`
			Size        int    `json:"size"`
			Attachments []struct {
				ServerID string `json:"server_id"`
			} `json:"attachments"`
		}
		if err := listJSON(ctx, vc, "/volumes/detail", "volumes", &vols); err != nil {
			return nil, err
		}
		for _, v := range vols {
			ref := root + "/volume/" + v.ID
			o.Entities = append(o.Entities, provider.EntityObservation{Type: "openstack.volume", Name: v.Name, ProviderRef: ref, Attrs: map[string]any{"size_gb": v.Size}, ObservedState: map[string]any{"status": v.Status}})
			for _, a := range v.Attachments {
				rel(root+"/server/"+a.ServerID, ref, "depends_on")
			}
		}
		cov["volumes"] = len(vols)
	} else {
		o.NotRead(err.Error(), provider.Scope{Type: "openstack.volume"})
	}
	o.Coverage = cov
	return o, nil
}
