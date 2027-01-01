// Package meshcentral is the first-party MeshCentral provider (CAP-INT-043). MeshCentral is a
// self-hosted remote management server for agent-managed machines, Intel AMT devices and
// agentless local devices. The provider reads the server, its device groups (with whether the
// connected account administers them) and its devices with connection and power state, and
// manages device groups and agentless local devices through the change pipeline. It speaks
// MeshCentral's control WebSocket (control.ashx) as a signed-in user.
//
// It never opens remote desktop, terminal, file or power sessions, never runs commands on
// devices and never installs or removes agents: those stay in MeshCentral, behind its own
// rights and auditing.
package meshcentral

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
)

// Name is the provider identifier.
const Name = "meshcentral"

// Provider implements provider.Provider for MeshCentral.
type Provider struct{}

// New returns a provider.
func New() *Provider { return &Provider{} }

var groupKinds = map[int]string{1: "intel_amt", 2: "agent", 3: "local", 4: "ip_kvm"}

// Agentless device types MeshCentral accepts for local devices.
var localOS = map[string]int{"windows": 4, "linux": 6, "macos": 29}

var hostRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.:\-]{0,252})$`)

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	group := provider.ParamSpec{Name: "group", Type: "string", Required: true, Description: "Device group name"}
	return provider.Capabilities{
		Name: Name, DisplayName: "MeshCentral", Category: "infrastructure", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"MeshCentral 1.3.3 (npm package, local accounts, no agents connected)"}, Discover: provider.Supported,
		Config: []provider.ParamSpec{{Name: "url", Type: "string", Required: true, Description: "https URL of the server"},
			{Name: "user", Type: "string", Required: true},
			{Name: "ca_cert", Type: "string", Description: "PEM root certificate of the server (MeshCentral's root-cert-public.crt for its own certificates)"},
			{Name: "tls_server_name", Type: "string", Description: "Certificate name when it differs from the URL's host"},
			{Name: "groups", Type: "string_list", Description: "Limit discovery to these device groups"}},
		SecretHint: "The password of the MeshCentral account, stored as a secret reference. Accounts with two-factor sign-in cannot be used; create a dedicated account with rights on the groups to manage.",
		Operations: []provider.OperationSpec{
			{Name: "meshcentral.create_device_group", Title: "Create device group", Support: provider.Supported, BaseRisk: "low", Idempotent: true, PlanExact: true,
				Description: "Creates an agent group or an agentless local device group.", Rollback: "meshcentral.delete_device_group while it holds no devices",
				Undo: provider.UndoBy("meshcentral.delete_device_group", "name"),
				Params: []provider.ParamSpec{{Name: "name", Type: "string", Required: true}, {Name: "kind", Type: "string", Required: true, Description: "agent or local"},
					{Name: "description", Type: "string"}}},
			{Name: "meshcentral.delete_device_group", Title: "Delete empty device group", Support: provider.Supported, BaseRisk: "high", Destructive: true, Idempotent: true, PlanExact: true,
				Description: "Deletes a device group that holds no devices; never removes devices or agents.", Rollback: "meshcentral.create_device_group with the recorded kind and description",
				Undo:   provider.UndoBy("meshcentral.create_device_group", "name", "kind=$fact:group_kind", "description=$?fact:group_description"),
				Params: []provider.ParamSpec{{Name: "name", Type: "string", Required: true}}},
			{Name: "meshcentral.add_local_device", Title: "Add agentless local device", Support: provider.Supported, BaseRisk: "low", Idempotent: true, PlanExact: true,
				Description: "Registers a device without an agent (reached by its address) in a local device group.", Rollback: "meshcentral.remove_local_device",
				Undo: provider.UndoBy("meshcentral.remove_local_device", "group", "name"),
				Params: []provider.ParamSpec{group, {Name: "name", Type: "string", Required: true}, {Name: "host", Type: "string", Required: true, Description: "Address or host name"},
					{Name: "os", Type: "string", Required: true, Description: "windows, linux or macos"}}},
			{Name: "meshcentral.remove_local_device", Title: "Remove agentless local device", Support: provider.Supported, BaseRisk: "medium", Destructive: true, Idempotent: true, PlanExact: true,
				Description: "Removes an agentless device from a local device group. Agent-managed devices are refused.", Rollback: "meshcentral.add_local_device with the recorded host and os",
				Undo:   provider.UndoBy("meshcentral.add_local_device", "group", "name", "host=$fact:previous.host", "os=$fact:previous.os"),
				Params: []provider.ParamSpec{group, {Name: "name", Type: "string", Required: true}}},
		},
		Limitations: []string{"Remote desktop, terminal, files, power actions, commands and agent installs are not offered; they stay in MeshCentral.",
			"Names are matched exactly; when two groups or two devices in a group share a name the change is refused.",
			"Accounts with two-factor sign-in are refused by MeshCentral's control channel; use a dedicated account.",
			"Tested against MeshCentral 1.3.3 with agentless local devices only; agent and Intel AMT state is read from the same fields but no real agent was connected."},
		CatalogIDs: []string{"CAP-INT-043"},
	}
}

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := parseConfig(m)
	if err != nil {
		return provider.Permanent(err.Error(), nil)
	}
	return nil
}

func open(ctx context.Context, cn provider.Connection) (*session, config, error) {
	c, err := parseConfig(cn.Config)
	if err != nil {
		return nil, c, provider.Permanent(err.Error(), nil)
	}
	s, err := dial(ctx, c, cn.Secret)
	return s, c, err
}

// Health signs in and lists the device groups.
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	s, _, err := open(ctx, cn)
	if err != nil {
		return err
	}
	defer s.close()
	_, err = s.groups()
	return err
}

func (c config) root(s *session) string {
	name := str(s.info["name"])
	if name == "" {
		name = c.base.Host
	}
	return "meshcentral://" + name
}

// Discover reads the server, device groups and devices.
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	s, c, err := open(ctx, cn)
	if err != nil {
		return nil, err
	}
	defer s.close()
	groups, err := s.groups()
	if err != nil {
		return nil, err
	}
	nodes, err := s.nodes()
	if err != nil {
		return nil, err
	}
	root := c.root(s)
	o := &provider.Observation{ObservedAt: time.Now().UTC(), Coverage: map[string]any{"not_inspected": []string{"user accounts", "device sessions", "events", "agent software inventory"}}}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "meshcentral.server", Name: str(s.info["name"]), ProviderRef: root,
		Attrs: map[string]any{"port": num(s.info["port"]), "account": str(s.user["name"])}, ObservedState: map[string]any{"healthy": true}})
	rel := func(a, b string) {
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: a, DstRef: b, Type: "contains", Method: provider.MethodObservedConfig, Confidence: 1})
	}
	byID := map[string]group{}
	for _, want := range c.groups {
		if !slices.ContainsFunc(groups, func(g group) bool { return g.Name == want }) {
			o.NotRead("device group "+want+" not found or not visible to this account", provider.Scope{Under: root + "/group/" + want})
		}
	}
	for _, g := range groups {
		if len(c.groups) > 0 && !slices.Contains(c.groups, g.Name) {
			continue
		}
		byID[g.ID] = g
		ref := root + "/group/" + g.Name
		count := 0
		for _, n := range nodes {
			if n.Group == g.ID {
				count++
			}
		}
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "meshcentral.device_group", Name: g.Name, ProviderRef: ref,
			Attrs:         map[string]any{"kind": groupKinds[g.Type], "description": g.Desc, "administered": g.Admin},
			ObservedState: map[string]any{"devices": count}})
		rel(root, ref)
	}
	for _, n := range nodes {
		g, ok := byID[n.Group]
		if !ok {
			continue
		}
		gref := root + "/group/" + g.Name
		ref := gref + "/device/" + n.Name
		attrs := map[string]any{"kind": groupKinds[n.Type], "host": n.Host}
		if n.OS != "" {
			attrs["os"] = n.OS
		}
		if n.Type == 3 {
			attrs["os"] = osName(n.AgentID)
		}
		state := map[string]any{"agent_connected": n.Conn&1 != 0, "amt_connected": n.Conn&2 != 0, "relay_connected": n.Conn&4 != 0}
		if n.Type == 3 {
			state = map[string]any{"agentless": true}
		}
		if p, ok := powerStates[n.Power]; ok && n.Power != 0 {
			state["power"] = p
		}
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "meshcentral.device", Name: n.Name, ProviderRef: ref, Attrs: attrs, ObservedState: state})
		rel(gref, ref)
	}
	return o, nil
}

var powerStates = map[int]string{1: "on", 2: "sleep", 3: "sleep", 4: "sleep", 5: "off", 6: "off", 7: "present", 8: "off"}

func osName(t int) string {
	for k, v := range localOS {
		if v == t {
			return k
		}
	}
	return fmt.Sprintf("type %d", t)
}
