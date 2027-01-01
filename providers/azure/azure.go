// Package azure is the first-party provider for Microsoft Azure subscriptions (CAP-INF-004):
// a Microsoft Entra service principal (client credentials) and Azure Resource Manager for
// discovery of resource groups, virtual machines with their power state, managed disks and
// virtual networks, VM start/deallocate/power-off and managed-disk snapshots. Long-running
// operations are followed through their Azure-AsyncOperation (or Location) URL.
package azure

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/restclient"
)

// Name is the provider identifier.
const Name = "azure"

// Provider implements provider.Provider for Azure.
type Provider struct {
	// Poll is the long-running operation polling interval (tests shorten it).
	Poll time.Duration
}

// New returns a provider.
func New() *Provider { return &Provider{Poll: 5 * time.Second} }

const (
	computeAPI = "2024-07-01"
	diskAPI    = "2024-03-02"
	networkAPI = "2024-05-01"
	rgAPI      = "2022-09-01"
)

var guidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

type client struct {
	arm *restclient.Client
	sub string
}

func cfg(cn provider.Connection) (tenant, clientID, sub, login, arm string, err error) {
	tenant, clientID, sub = provider.StringParam(cn.Config, "tenant_id"), provider.StringParam(cn.Config, "client_id"), provider.StringParam(cn.Config, "subscription_id")
	if !guidRe.MatchString(tenant) || !guidRe.MatchString(clientID) || !guidRe.MatchString(sub) {
		return "", "", "", "", "", provider.Permanent("tenant_id, client_id and subscription_id must be GUIDs", nil)
	}
	login = strings.TrimRight(provider.StringParam(cn.Config, "authority_host"), "/")
	if login == "" {
		login = "https://login.microsoftonline.com"
	}
	arm = strings.TrimRight(provider.StringParam(cn.Config, "resource_manager"), "/")
	if arm == "" {
		arm = "https://management.azure.com"
	}
	return
}

func newClient(ctx context.Context, cn provider.Connection) (*client, error) {
	tenant, clientID, sub, login, arm, err := cfg(cn)
	if err != nil {
		return nil, err
	}
	if cn.Secret == "" {
		return nil, provider.WithCode(provider.Permanent("the secret must be the service principal's client secret", nil), provider.CodeAuth)
	}
	allow := provider.BoolParam(cn.Config, "allow_http", false)
	lc, err := restclient.New(login, allow)
	if err != nil {
		return nil, err
	}
	scope := provider.StringParam(cn.Config, "scope")
	if scope == "" {
		scope = "https://management.azure.com/.default"
	}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {clientID}, "client_secret": {cn.Secret}, "scope": {scope}}
	code, b, err := lc.Raw(ctx, "POST", "/"+url.PathEscape(tenant)+"/oauth2/v2.0/token", []byte(form.Encode()), "application/x-www-form-urlencoded")
	if err != nil && code != 400 && code != 401 {
		return nil, err
	}
	var tok struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	_ = json.Unmarshal(b, &tok)
	if tok.AccessToken == "" {
		return nil, provider.WithCode(provider.Permanent("Microsoft Entra refused the service principal: "+tok.Error, nil), provider.CodeAuth)
	}
	ac, err := restclient.New(arm, allow)
	if err != nil {
		return nil, err
	}
	ac.Bearer = tok.AccessToken
	return &client{arm: ac, sub: sub}, nil
}

// maxPages bounds one list; Azure pages hold up to 1000 items.
const maxPages = 200

func (c *client) path(p, api string) string {
	sep := "?"
	if strings.Contains(p, "?") {
		sep = "&"
	}
	return p + sep + "api-version=" + api
}

// list follows nextLink pages. It fails rather than return part of a list, because what is
// missing from a list reads as deleted.
func (c *client) list(ctx context.Context, p, api string, out *[]json.RawMessage) error {
	next := c.path(p, api)
	for i := 0; next != ""; i++ {
		if i >= maxPages {
			return provider.Business("more than %d pages for %s; split the connection by subscription", maxPages, p)
		}
		var page struct {
			Value    []json.RawMessage `json:"value"`
			NextLink string            `json:"nextLink"`
		}
		code, err := c.arm.Do(ctx, "GET", next, nil, &page)
		if err != nil {
			return err
		}
		if code != 200 {
			return provider.Business("Azure answered %d for %s", code, p)
		}
		*out = append(*out, page.Value...)
		next = ""
		if page.NextLink != "" {
			u, err := url.Parse(page.NextLink)
			if err != nil {
				return err
			}
			next = u.RequestURI()
		}
	}
	return nil
}

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	rg := provider.ParamSpec{Name: "resource_group", Type: "string", Required: true}
	return provider.Capabilities{
		Name: Name, DisplayName: "Microsoft Azure", Category: "cloud", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"SIMULATED Microsoft Entra token endpoint and Azure Resource Manager only; never run against a real subscription"},
		Discover:       provider.Supported,
		Config: []provider.ParamSpec{{Name: "tenant_id", Type: "string", Required: true}, {Name: "client_id", Type: "string", Required: true},
			{Name: "subscription_id", Type: "string", Required: true}, {Name: "resource_groups", Type: "string_list", Description: "Limit changes to these resource groups"},
			{Name: "authority_host", Type: "string", Description: "Sovereign clouds: https://login.microsoftonline.us, https://login.chinacloudapi.cn"},
			{Name: "resource_manager", Type: "string", Description: "Sovereign clouds: https://management.usgovcloudapi.net"}, {Name: "scope", Type: "string"},
			{Name: "allow_http", Type: "bool", Default: false}},
		SecretHint: "The client secret of a service principal with a role scoped to the subscription or resource groups (Reader plus Virtual Machine Contributor and Disk Snapshot Contributor for the operations), stored as a secret reference.",
		Operations: []provider.OperationSpec{
			{Name: "azure.set_vm_power", Title: "Start, deallocate or power off a VM", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "running starts; deallocated stops and releases compute (no compute charges); stopped powers off but keeps the host (still billed).",
				Rollback:    "azure.set_vm_power with the previous state",
				Undo:        provider.UndoBy("azure.set_vm_power", "resource_group", "vm", "state=$fact:previous_state"),
				Params:      []provider.ParamSpec{rg, {Name: "vm", Type: "string", Required: true}, {Name: "state", Type: "string", Required: true, Enum: []string{"running", "deallocated", "stopped"}}}},
			{Name: "azure.create_disk_snapshot", Title: "Snapshot a managed disk", Support: provider.Supported, BaseRisk: "low", Idempotent: true, PlanExact: true,
				Description: "Creates a full snapshot of a managed disk in the disk's resource group and region. An existing snapshot with the name is a no-op.",
				Rollback:    "delete the snapshot in Azure",
				Params:      []provider.ParamSpec{rg, {Name: "disk", Type: "string", Required: true}, {Name: "name", Type: "string", Required: true}}},
		},
		Limitations: []string{"Built against the documented Azure Resource Manager and Entra APIs and tested only against a SIMULATED service: no real subscription has been used.",
			"Discovery covers resource groups, VMs, managed disks and virtual networks; App Service, AKS, SQL, storage accounts and costs are not read.",
			"Nothing is deleted. Managed identity and certificate credentials are not supported yet; only client secrets."},
		CatalogIDs: []string{"CAP-INF-004"},
	}
}

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, _, _, _, _, err := cfg(provider.Connection{Config: m})
	return err
}

// Health signs in and reads the subscription.
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	c, err := newClient(ctx, cn)
	if err != nil {
		return err
	}
	var s struct {
		State string `json:"state"`
	}
	code, err := c.arm.Do(ctx, "GET", c.path("/subscriptions/"+c.sub, rgAPI), nil, &s)
	if err != nil {
		return err
	}
	if code != 200 {
		return provider.WithCode(provider.Permanent(fmt.Sprintf("subscription not readable (%d)", code), nil), provider.CodeAuth)
	}
	if s.State != "" && s.State != "Enabled" {
		return provider.Business("subscription is %s", s.State)
	}
	return nil
}

type vm struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Location   string `json:"location"`
	Properties struct {
		HardwareProfile struct {
			Size string `json:"vmSize"`
		} `json:"hardwareProfile"`
		StorageProfile struct {
			OSDisk struct {
				ManagedDisk struct {
					ID string `json:"id"`
				} `json:"managedDisk"`
			} `json:"osDisk"`
		} `json:"storageProfile"`
		ProvisioningState string `json:"provisioningState"`
	} `json:"properties"`
}

func rgOf(id string) string {
	parts := strings.Split(id, "/")
	for i := range parts {
		if strings.EqualFold(parts[i], "resourceGroups") && i+1 < len(parts) {
			return parts[i+1]
		}
	}
	return ""
}

func (c *client) vmPath(rg, name string) string {
	return "/subscriptions/" + c.sub + "/resourceGroups/" + url.PathEscape(rg) + "/providers/Microsoft.Compute/virtualMachines/" + url.PathEscape(name)
}

// powerState reads the VM's PowerState/... status: running, deallocated, stopped, starting...
func (c *client) powerState(ctx context.Context, rg, name string) (string, bool, error) {
	var iv struct {
		Statuses []struct {
			Code string `json:"code"`
		} `json:"statuses"`
	}
	code, err := c.arm.Do(ctx, "GET", c.path(c.vmPath(rg, name)+"/instanceView", computeAPI), nil, &iv)
	if err != nil || code == 404 {
		return "", false, err
	}
	for _, s := range iv.Statuses {
		if v, ok := strings.CutPrefix(s.Code, "PowerState/"); ok {
			return v, true, nil
		}
	}
	return "unknown", true, nil
}

// Discover reads resource groups, VMs (with power state), disks and virtual networks.
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	c, err := newClient(ctx, cn)
	if err != nil {
		return nil, err
	}
	root := "azure://" + c.sub
	o := &provider.Observation{ObservedAt: time.Now().UTC()}
	rel := func(a, b, t string) {
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: a, DstRef: b, Type: t, Method: provider.MethodObservedConfig, Confidence: 1})
	}
	ref := func(id string) string { return "azure:/" + strings.ToLower(id) }
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "azure.subscription", Name: c.sub, ProviderRef: root})
	var raw []json.RawMessage
	if err := c.list(ctx, "/subscriptions/"+c.sub+"/resourcegroups", rgAPI, &raw); err != nil {
		return nil, err
	}
	for _, r := range raw {
		var g struct{ ID, Name, Location string }
		_ = json.Unmarshal(r, &g)
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "azure.resource_group", Name: g.Name, ProviderRef: ref(g.ID), Attrs: map[string]any{"location": g.Location}})
		rel(root, ref(g.ID), "contains")
	}
	cov := map[string]any{"resource_groups": len(raw)}
	raw = nil
	if err := c.list(ctx, "/subscriptions/"+c.sub+"/providers/Microsoft.Compute/virtualMachines", computeAPI, &raw); err != nil {
		return nil, err
	}
	for _, r := range raw {
		var v vm
		_ = json.Unmarshal(r, &v)
		state, _, err := c.powerState(ctx, rgOf(v.ID), v.Name)
		if err != nil {
			o.Warnings = append(o.Warnings, "power state of "+v.Name+": "+err.Error())
		}
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "azure.vm", Name: v.Name, ProviderRef: ref(v.ID),
			Attrs:         map[string]any{"size": v.Properties.HardwareProfile.Size, "location": v.Location, "resource_group": rgOf(v.ID)},
			ObservedState: map[string]any{"power": state, "provisioning": v.Properties.ProvisioningState}})
		rel(ref("/subscriptions/"+c.sub+"/resourceGroups/"+rgOf(v.ID)), ref(v.ID), "contains")
		if d := v.Properties.StorageProfile.OSDisk.ManagedDisk.ID; d != "" {
			rel(ref(v.ID), ref(d), "depends_on")
		}
	}
	cov["vms"] = len(raw)
	raw = nil
	if err := c.list(ctx, "/subscriptions/"+c.sub+"/providers/Microsoft.Compute/disks", diskAPI, &raw); err != nil {
		return nil, err
	}
	for _, r := range raw {
		var d struct {
			ID, Name, Location string
			Properties         struct {
				DiskSizeGB int    `json:"diskSizeGB"`
				DiskState  string `json:"diskState"`
				Encryption struct {
					Type string `json:"type"`
				} `json:"encryption"`
			}
		}
		_ = json.Unmarshal(r, &d)
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "azure.disk", Name: d.Name, ProviderRef: ref(d.ID),
			Attrs: map[string]any{"size_gb": d.Properties.DiskSizeGB, "encryption": d.Properties.Encryption.Type}, ObservedState: map[string]any{"state": d.Properties.DiskState}})
	}
	cov["disks"] = len(raw)
	raw = nil
	if err := c.list(ctx, "/subscriptions/"+c.sub+"/providers/Microsoft.Network/virtualNetworks", networkAPI, &raw); err != nil {
		return nil, err
	}
	for _, r := range raw {
		var n struct {
			ID, Name, Location string
			Properties         struct {
				AddressSpace struct {
					Prefixes []string `json:"addressPrefixes"`
				} `json:"addressSpace"`
			}
		}
		_ = json.Unmarshal(r, &n)
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "azure.vnet", Name: n.Name, ProviderRef: ref(n.ID), Attrs: map[string]any{"prefixes": n.Properties.AddressSpace.Prefixes, "location": n.Location}})
	}
	cov["vnets"] = len(raw)
	o.Coverage = cov
	return o, nil
}

// waitAsync follows a long-running operation from its response headers.
func (p *Provider) waitAsync(ctx context.Context, c *client, h http.Header, limit time.Duration) error {
	op := h.Get("Azure-AsyncOperation")
	if op == "" {
		op = h.Get("Location")
	}
	if op == "" {
		return nil
	}
	u, err := url.Parse(op)
	if err != nil {
		return err
	}
	deadline := time.Now().Add(limit)
	for {
		var st struct {
			Status string `json:"status"`
			Error  struct {
				Code, Message string
			} `json:"error"`
		}
		code, err := c.arm.Do(ctx, "GET", u.RequestURI(), nil, &st)
		if err != nil {
			return err
		}
		switch {
		case st.Status == "Succeeded" || (st.Status == "" && code == 200):
			return nil
		case st.Status == "Failed" || st.Status == "Canceled":
			return provider.Business("Azure operation %s: %s %s", st.Status, st.Error.Code, st.Error.Message)
		}
		if time.Now().After(deadline) {
			return provider.WithCode(provider.Transient("Azure operation still running", nil), provider.CodeTimeout)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(p.Poll):
		}
	}
}
