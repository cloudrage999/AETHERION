// Package redfish is the first-party DMTF Redfish provider for baseboard management
// controllers (CAP-INT-013). It discovers systems, chassis and managers with their power
// state, health and firmware, sets one-time boot overrides, and requests power actions.
//
// Power actions are verified by reading PowerState back until it reaches the expected state.
// A BMC that accepts the request but never changes state (as the DMTF mockup server does)
// therefore yields verification_failed, never a reported success.
package redfish

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"github.com/aetherion/aetherion/pkg/provider/netguard"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/restclient"
)

// Name is the provider identifier.
const Name = "redfish"

// Provider implements provider.Provider for Redfish.
type Provider struct {
	// PowerWait bounds how long Verify polls PowerState after a power action.
	PowerWait time.Duration
}

// New returns a provider.
func New() *Provider { return &Provider{PowerWait: 90 * time.Second} }

var (
	systemRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	resets   = []string{"On", "ForceOn", "ForceOff", "GracefulShutdown", "GracefulRestart", "ForceRestart", "PowerCycle"}
	targets  = []string{"None", "Pxe", "Cd", "Usb", "Hdd", "BiosSetup", "Utilities", "Diags", "SDCard", "UefiTarget", "UefiHttp"}
)

// expected is the PowerState a reset should end in.
func expected(reset string) string {
	switch reset {
	case "ForceOff", "GracefulShutdown":
		return "Off"
	}
	return "On"
}

func client(cn provider.Connection) (*restclient.Client, error) {
	c, err := restclient.New(provider.StringParam(cn.Config, "url"), provider.BoolParam(cn.Config, "allow_http", false))
	if err != nil {
		return nil, err
	}
	if ca := provider.StringParam(cn.Config, "ca_cert"); ca != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(ca)) {
			return nil, provider.Permanent("ca_cert must be PEM-encoded certificates", nil)
		}
		c.HTTP.Transport = &http.Transport{Proxy: http.ProxyFromEnvironment, DialContext: netguard.DialContext, TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	}
	if u := provider.StringParam(cn.Config, "user"); u != "" {
		c.User, c.Pass = u, cn.Secret
	}
	c.Header = map[string]string{"OData-Version": "4.0"}
	return c, nil
}

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	sys := provider.ParamSpec{Name: "system", Type: "string", Required: true, Description: "System id under /redfish/v1/Systems"}
	return provider.Capabilities{
		Name: Name, DisplayName: "Redfish BMC", Category: "infrastructure", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"DMTF Redfish Mockup Server 1.3 (public-rackmount1 mockup)"}, Discover: provider.Supported,
		Config: []provider.ParamSpec{{Name: "url", Type: "string", Required: true, Description: "BMC base URL, for example https://10.0.0.5"},
			{Name: "user", Type: "string", Description: "BMC account (the password is the secret)"},
			{Name: "ca_cert", Type: "string", Description: "PEM CA bundle for the BMC's certificate (there is no insecure mode)"},
			{Name: "allow_http", Type: "bool", Default: false}},
		SecretHint: "The BMC account's password, stored as a secret reference. Use a dedicated operator account, not the BMC administrator.",
		Operations: []provider.OperationSpec{
			{Name: "redfish.set_boot_override", Title: "Set boot override", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "Sets BootSourceOverrideTarget and BootSourceOverrideEnabled (Once or Continuous, or Disabled) with PATCH, then reads the system back.",
				Rollback:    "set the previous override recorded in the plan",
				Undo:        provider.UndoBy("redfish.set_boot_override", "system", "target=$fact:previous_target", "enabled=$fact:previous_enabled"),
				Params: []provider.ParamSpec{sys, {Name: "target", Type: "string", Required: true, Enum: targets},
					{Name: "enabled", Type: "string", Default: "Once", Enum: []string{"Once", "Continuous", "Disabled"}}}},
			{Name: "redfish.power", Title: "Power action", Support: provider.Supported, BaseRisk: "high", Destructive: true, Idempotent: false, PlanExact: true,
				Description: "Requests ComputerSystem.Reset with the given type, after checking the BMC allows it. Verified only when PowerState reaches the expected state (Off for ForceOff and GracefulShutdown, On otherwise) within the wait; restarts can only be verified as On.",
				Rollback:    "a power action is not reversible; power the system on again if needed",
				Params:      []provider.ParamSpec{sys, {Name: "reset_type", Type: "string", Required: true, Enum: resets}}},
		},
		Limitations: []string{"IPMI is not supported; use Redfish where the BMC offers it.", "Firmware updates, BIOS settings, virtual media and account management are not implemented.",
			"Session (X-Auth-Token) login is not used; requests use basic authentication over TLS.",
			"Tested only against the DMTF mockup server, which accepts power actions without changing PowerState, so power verification there reports verification_failed."},
		CatalogIDs: []string{"CAP-INT-013"},
	}
}

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := client(provider.Connection{Config: m})
	return err
}

type link struct {
	ID string `json:"@odata.id"`
}

type collection struct {
	Members []link `json:"Members"`
}

type status struct {
	State        string `json:"State"`
	Health       string `json:"Health"`
	HealthRollup string `json:"HealthRollup"`
}

type system struct {
	ID           string `json:"Id"`
	Name         string `json:"Name"`
	Manufacturer string `json:"Manufacturer"`
	Model        string `json:"Model"`
	SerialNumber string `json:"SerialNumber"`
	SKU          string `json:"SKU"`
	BiosVersion  string `json:"BiosVersion"`
	PowerState   string `json:"PowerState"`
	Status       status `json:"Status"`
	Boot         struct {
		Target  string   `json:"BootSourceOverrideTarget"`
		Enabled string   `json:"BootSourceOverrideEnabled"`
		Allowed []string `json:"BootSourceOverrideTarget@Redfish.AllowableValues"`
	} `json:"Boot"`
	ProcessorSummary struct {
		Count int    `json:"Count"`
		Model string `json:"Model"`
	} `json:"ProcessorSummary"`
	MemorySummary struct {
		TotalSystemMemoryGiB float64 `json:"TotalSystemMemoryGiB"`
	} `json:"MemorySummary"`
	Actions struct {
		Reset struct {
			Target  string   `json:"target"`
			Allowed []string `json:"ResetType@Redfish.AllowableValues"`
		} `json:"#ComputerSystem.Reset"`
	} `json:"Actions"`
	Links struct {
		Chassis   []link `json:"Chassis"`
		ManagedBy []link `json:"ManagedBy"`
	} `json:"Links"`
}

type chassis struct {
	ID           string `json:"Id"`
	Name         string `json:"Name"`
	ChassisType  string `json:"ChassisType"`
	Manufacturer string `json:"Manufacturer"`
	Model        string `json:"Model"`
	SerialNumber string `json:"SerialNumber"`
	PowerState   string `json:"PowerState"`
	Status       status `json:"Status"`
}

type manager struct {
	ID              string `json:"Id"`
	Name            string `json:"Name"`
	ManagerType     string `json:"ManagerType"`
	FirmwareVersion string `json:"FirmwareVersion"`
	Model           string `json:"Model"`
	Status          status `json:"Status"`
}

// Health reads the service root.
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	c, err := client(cn)
	if err != nil {
		return err
	}
	var root struct {
		RedfishVersion string `json:"RedfishVersion"`
	}
	code, err := c.Do(ctx, "GET", "/redfish/v1/", nil, &root)
	if err != nil {
		return err
	}
	if code == 404 || root.RedfishVersion == "" {
		return provider.Permanent("not a Redfish service", nil)
	}
	// The service root may be public; read a protected collection to check the credentials.
	_, err = c.Do(ctx, "GET", "/redfish/v1/Systems", nil, nil)
	return err
}

// members lists a collection's member paths, refusing links outside /redfish/v1.
func members(ctx context.Context, c *restclient.Client, path string) ([]string, error) {
	var col collection
	if _, err := c.Do(ctx, "GET", path, nil, &col); err != nil {
		return nil, err
	}
	out := []string{}
	for _, m := range col.Members {
		if strings.HasPrefix(m.ID, "/redfish/v1/") && !strings.Contains(m.ID, "..") {
			out = append(out, m.ID)
		}
	}
	return out, nil
}

func (p *Provider) root(c *restclient.Client) string {
	u, _ := url.Parse(c.Base)
	return "redfish://" + u.Host
}

// Discover reads systems, chassis and managers and how they relate.
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	c, err := client(cn)
	if err != nil {
		return nil, err
	}
	var svc struct {
		RedfishVersion string `json:"RedfishVersion"`
		UUID           string `json:"UUID"`
		Product        string `json:"Product"`
		Vendor         string `json:"Vendor"`
	}
	if _, err := c.Do(ctx, "GET", "/redfish/v1/", nil, &svc); err != nil {
		return nil, err
	}
	root := p.root(c)
	o := &provider.Observation{ObservedAt: time.Now().UTC()}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "redfish.service", Name: strings.TrimPrefix(root, "redfish://"), ProviderRef: root,
		Attrs: map[string]any{"redfish_version": svc.RedfishVersion, "uuid": svc.UUID, "product": svc.Product, "vendor": svc.Vendor}})
	ref := func(path string) string { return root + strings.TrimPrefix(path, "/redfish/v1") }
	rel := func(src, dst, typ string) {
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: src, DstRef: dst, Type: typ, Method: provider.MethodObservedConfig, Confidence: 1})
	}
	sysPaths, err := members(ctx, c, "/redfish/v1/Systems")
	if err != nil {
		return nil, err
	}
	for _, sp := range sysPaths {
		var s system
		if _, err := c.Do(ctx, "GET", sp, nil, &s); err != nil {
			return nil, err
		}
		r := ref(sp)
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "redfish.system", Name: s.ID, ProviderRef: r,
			Attrs: map[string]any{"manufacturer": s.Manufacturer, "model": s.Model, "serial": s.SerialNumber, "sku": s.SKU, "bios_version": s.BiosVersion,
				"cpus": s.ProcessorSummary.Count, "cpu_model": s.ProcessorSummary.Model, "memory_gib": s.MemorySummary.TotalSystemMemoryGiB,
				"reset_types": s.Actions.Reset.Allowed},
			ObservedState: map[string]any{"power_state": s.PowerState, "health": s.Status.Health, "health_rollup": s.Status.HealthRollup, "state": s.Status.State,
				"boot_override_target": s.Boot.Target, "boot_override_enabled": s.Boot.Enabled}})
		rel(root, r, "contains")
		for _, ch := range s.Links.Chassis {
			rel(ref(ch.ID), r, "houses")
		}
		for _, m := range s.Links.ManagedBy {
			rel(ref(m.ID), r, "manages")
		}
	}
	chPaths, err := members(ctx, c, "/redfish/v1/Chassis")
	if err != nil {
		return nil, err
	}
	for _, cp := range chPaths {
		var ch chassis
		if _, err := c.Do(ctx, "GET", cp, nil, &ch); err != nil {
			return nil, err
		}
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "redfish.chassis", Name: ch.ID, ProviderRef: ref(cp),
			Attrs:         map[string]any{"type": ch.ChassisType, "manufacturer": ch.Manufacturer, "model": ch.Model, "serial": ch.SerialNumber},
			ObservedState: map[string]any{"power_state": ch.PowerState, "health": ch.Status.Health}})
		rel(root, ref(cp), "contains")
	}
	mgPaths, err := members(ctx, c, "/redfish/v1/Managers")
	if err != nil {
		return nil, err
	}
	for _, mp := range mgPaths {
		var m manager
		if _, err := c.Do(ctx, "GET", mp, nil, &m); err != nil {
			return nil, err
		}
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "redfish.manager", Name: m.ID, ProviderRef: ref(mp),
			Attrs:         map[string]any{"type": m.ManagerType, "firmware": m.FirmwareVersion, "model": m.Model},
			ObservedState: map[string]any{"health": m.Status.Health, "state": m.Status.State}})
		rel(root, ref(mp), "contains")
	}
	return o, nil
}

func (p *Provider) loadSystem(ctx context.Context, c *restclient.Client, id string) (*system, error) {
	if !systemRe.MatchString(id) {
		return nil, provider.Business("system must be a Redfish system id")
	}
	var s system
	code, err := c.Do(ctx, "GET", "/redfish/v1/Systems/"+id, nil, &s)
	if err != nil {
		return nil, err
	}
	if code == 404 {
		return nil, provider.WithCode(provider.Business("system %s does not exist", id), provider.CodeNotFound)
	}
	return &s, nil
}

type bootReq struct{ target, enabled string }

func parseBoot(r provider.ChangeRequest) (bootReq, error) {
	b := bootReq{target: provider.StringParam(r.Params, "target"), enabled: provider.StringParam(r.Params, "enabled")}
	if b.enabled == "" {
		b.enabled = "Once"
	}
	if !slices.Contains(targets, b.target) {
		return b, provider.Business("target must be one of %s", strings.Join(targets, ", "))
	}
	if !slices.Contains([]string{"Once", "Continuous", "Disabled"}, b.enabled) {
		return b, provider.Business("enabled must be Once, Continuous or Disabled")
	}
	return b, nil
}

// Plan reads the system and checks the request against what it allows.
func (p *Provider) Plan(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	c, err := client(cn)
	if err != nil {
		return nil, err
	}
	id := provider.StringParam(r.Params, "system")
	switch r.Operation {
	case "redfish.set_boot_override":
		b, err := parseBoot(r)
		if err != nil {
			return nil, err
		}
		s, err := p.loadSystem(ctx, c, id)
		if err != nil {
			return nil, err
		}
		if len(s.Boot.Allowed) > 0 && !slices.Contains(s.Boot.Allowed, b.target) {
			return nil, provider.Business("system %s does not allow boot target %s (allowed: %s)", id, b.target, strings.Join(s.Boot.Allowed, ", "))
		}
		ref := p.root(c) + "/Systems/" + id
		pl := &provider.Plan{Exact: true, TargetRef: ref, Facts: map[string]any{"previous_target": s.Boot.Target, "previous_enabled": s.Boot.Enabled, "power_state": s.PowerState}}
		if s.Boot.Target == b.target && s.Boot.Enabled == b.enabled {
			pl.Noop = true
			pl.Changes = []provider.PlannedChange{{Action: "noop", Type: "redfish.system", ProviderRef: ref, Detail: "already " + b.target + " (" + b.enabled + ")"}}
			return pl, nil
		}
		pl.Statements = []string{fmt.Sprintf("PATCH /redfish/v1/Systems/%s Boot{BootSourceOverrideTarget:%s, BootSourceOverrideEnabled:%s}", id, b.target, b.enabled)}
		pl.Changes = []provider.PlannedChange{{Action: "update", Type: "redfish.system", ProviderRef: ref,
			Detail: fmt.Sprintf("boot override %s/%s -> %s/%s", s.Boot.Target, s.Boot.Enabled, b.target, b.enabled)}}
		if b.enabled == "Continuous" {
			pl.Warnings = append(pl.Warnings, "a continuous override applies to every boot until it is changed again")
		}
		return pl, nil
	case "redfish.power":
		rt := provider.StringParam(r.Params, "reset_type")
		if !slices.Contains(resets, rt) {
			return nil, provider.Business("reset_type must be one of %s", strings.Join(resets, ", "))
		}
		s, err := p.loadSystem(ctx, c, id)
		if err != nil {
			return nil, err
		}
		if s.Actions.Reset.Target == "" {
			return nil, provider.Business("system %s does not offer ComputerSystem.Reset", id)
		}
		if len(s.Actions.Reset.Allowed) > 0 && !slices.Contains(s.Actions.Reset.Allowed, rt) {
			return nil, provider.Business("system %s does not allow reset type %s (allowed: %s)", id, rt, strings.Join(s.Actions.Reset.Allowed, ", "))
		}
		ref := p.root(c) + "/Systems/" + id
		want := expected(rt)
		pl := &provider.Plan{Exact: true, TargetRef: ref, Facts: map[string]any{"power_state": s.PowerState, "expected_power_state": want, "health": s.Status.Health}}
		if (rt == "On" || rt == "ForceOn") && s.PowerState == "On" || (rt == "ForceOff" || rt == "GracefulShutdown") && s.PowerState == "Off" {
			pl.Noop = true
			pl.Changes = []provider.PlannedChange{{Action: "noop", Type: "redfish.system", ProviderRef: ref, Detail: "already " + s.PowerState}}
			return pl, nil
		}
		pl.Statements = []string{fmt.Sprintf("POST %s {ResetType:%s}", s.Actions.Reset.Target, rt)}
		pl.Changes = []provider.PlannedChange{{Action: "update", Type: "redfish.system", ProviderRef: ref, Detail: fmt.Sprintf("power %s: %s -> %s", rt, s.PowerState, want)}}
		if rt != "On" && rt != "ForceOn" {
			pl.Warnings = append(pl.Warnings, "everything running on this machine stops; forced actions do not let the operating system shut down cleanly")
		}
		return pl, nil
	}
	return nil, provider.Business("unknown operation %q", r.Operation)
}

// Apply sends the PATCH or the reset action.
func (p *Provider) Apply(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	pl, err := p.Plan(ctx, cn, r)
	if err != nil {
		return nil, err
	}
	if pl.Noop {
		return &provider.ApplyResult{Applied: false, Output: []string{pl.Changes[0].Detail}}, nil
	}
	c, _ := client(cn)
	id := provider.StringParam(r.Params, "system")
	switch r.Operation {
	case "redfish.set_boot_override":
		b, _ := parseBoot(r)
		body := map[string]any{"Boot": map[string]any{"BootSourceOverrideTarget": b.target, "BootSourceOverrideEnabled": b.enabled}}
		if _, err := c.Do(ctx, "PATCH", "/redfish/v1/Systems/"+id, body, nil); err != nil {
			return nil, err
		}
		return &provider.ApplyResult{Applied: true, Output: []string{pl.Changes[0].Detail}}, nil
	case "redfish.power":
		s, err := p.loadSystem(ctx, c, id)
		if err != nil {
			return nil, err
		}
		rt := provider.StringParam(r.Params, "reset_type")
		if _, err := c.Do(ctx, "POST", s.Actions.Reset.Target, map[string]any{"ResetType": rt}, nil); err != nil {
			return nil, err
		}
		return &provider.ApplyResult{Applied: true, Output: []string{"ResetType " + rt + " accepted by the BMC"}}, nil
	}
	return nil, provider.Business("unknown operation %q", r.Operation)
}

// Verify reads the system back; power actions are polled until the expected state.
func (p *Provider) Verify(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	c, err := client(cn)
	if err != nil {
		return nil, err
	}
	id := provider.StringParam(r.Params, "system")
	var ok bool
	var name, detail string
	switch r.Operation {
	case "redfish.set_boot_override":
		b, err := parseBoot(r)
		if err != nil {
			return nil, err
		}
		s, err := p.loadSystem(ctx, c, id)
		if err != nil {
			return nil, err
		}
		ok, name, detail = s.Boot.Target == b.target && s.Boot.Enabled == b.enabled, "boot override read back",
			fmt.Sprintf("%s (%s), wanted %s (%s)", s.Boot.Target, s.Boot.Enabled, b.target, b.enabled)
	case "redfish.power":
		want := expected(provider.StringParam(r.Params, "reset_type"))
		deadline := time.Now().Add(p.PowerWait)
		var state string
		for {
			s, err := p.loadSystem(ctx, c, id)
			if err != nil {
				return nil, err
			}
			state = s.PowerState
			if state == want || time.Now().After(deadline) {
				break
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(2 * time.Second):
			}
		}
		ok, name, detail = state == want, "PowerState reached "+want, fmt.Sprintf("PowerState %s after up to %s", state, p.PowerWait)
	default:
		return nil, provider.Business("unknown operation %q", r.Operation)
	}
	out := provider.Verified
	if !ok {
		out = provider.VerifyFailed
	}
	return &provider.VerifyResult{Outcome: out, Checks: []provider.Check{{Name: name, Passed: ok, Detail: detail}}}, nil
}
