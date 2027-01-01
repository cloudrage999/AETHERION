// Package ipmi is the first-party IPMI provider for baseboard management controllers
// (CAP-INT-012, CAP-INF-002). It speaks IPMI 2.0 over LAN (RMCP+, "lanplus") in pure Go: it
// discovers the BMC and chassis, requests chassis power actions and sets the boot device.
//
// Power actions are verified by reading the chassis power state back until it reaches the
// expected state; a BMC that acknowledges a command without acting yields verification_failed.
// IPMI 1.5 sessions (weak or no authentication) are not offered.
package ipmi

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/bougou/go-ipmi/pkg/client"
	"github.com/bougou/go-ipmi/pkg/command/chassis"
	"github.com/bougou/go-ipmi/pkg/types"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/netguard"
)

// Name is the provider identifier.
const Name = "ipmi"

// Provider implements provider.Provider for IPMI over LAN.
type Provider struct {
	// PowerWait bounds how long Verify polls the power state after a power action.
	PowerWait time.Duration
}

// New returns a provider.
func New() *Provider { return &Provider{PowerWait: 90 * time.Second} }

var (
	actions = []string{"on", "off", "soft_off", "cycle", "reset"}
	devices = map[string]types.BootDeviceSelector{"none": types.BootDeviceSelectorNoOverride, "pxe": types.BootDeviceSelectorForcePXE,
		"disk": types.BootDeviceSelectorForceHardDrive, "cdrom": types.BootDeviceSelectorForceCDROM, "bios": types.BootDeviceSelectorForceBIOSSetup}
	hostRe = regexp.MustCompile(`^[A-Za-z0-9.\-:\[\]]{1,253}$`)
	userRe = regexp.MustCompile(`^[^\x00-\x1f]{1,16}$`)
)

func deviceNames() []string {
	out := make([]string, 0, len(devices))
	for k := range devices {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// expectedOn is the power state an action should end in.
func expectedOn(action string) bool { return action != "off" && action != "soft_off" }

type conf struct {
	host        string
	port        int
	user        string
	cipherSuite int
	timeout     time.Duration
}

func parse(m map[string]any) (conf, error) {
	c := conf{host: provider.StringParam(m, "host"), port: provider.IntParam(m, "port", 623), user: provider.StringParam(m, "user"),
		cipherSuite: provider.IntParam(m, "cipher_suite", 0), timeout: time.Duration(provider.IntParam(m, "timeout_s", 5)) * time.Second}
	switch {
	case c.host == "" || !hostRe.MatchString(c.host):
		return c, provider.Permanent("host must be the BMC's address", nil)
	case c.port < 1 || c.port > 65535:
		return c, provider.Permanent("port must be 1-65535", nil)
	case !userRe.MatchString(c.user):
		return c, provider.Permanent("user must be 1-16 characters (IPMI limit)", nil)
	case !slices.Contains([]int{0, 3, 8, 12, 17}, c.cipherSuite):
		return c, provider.Permanent("cipher_suite must be 3, 8, 12 or 17 (authenticated, integrity-protected and encrypted), or 0 to negotiate", nil)
	case c.timeout < time.Second || c.timeout > 60*time.Second:
		return c, provider.Permanent("timeout_s must be 1-60", nil)
	}
	return c, nil
}

// resolve returns the address to dial after the worker egress policy has checked it, so the
// UDP session goes to the address that was checked.
func resolve(ctx context.Context, host string) (string, error) {
	h := strings.Trim(host, "[]")
	var addrs []netip.Addr
	if a, err := netip.ParseAddr(h); err == nil {
		addrs = []netip.Addr{a}
	} else {
		rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		ips, err := net.DefaultResolver.LookupNetIP(rctx, "ip", h)
		if err != nil || len(ips) == 0 {
			return "", provider.Transient("could not resolve "+h, err)
		}
		addrs = ips
	}
	a := addrs[0].Unmap()
	if pol := netguard.Current(); pol != nil {
		if err := pol.Check(a); err != nil {
			return "", provider.Permanent(err.Error(), err)
		}
	}
	return a.String(), nil
}

// session opens an authenticated RMCP+ session; the caller closes it.
func session(ctx context.Context, cn provider.Connection) (*client.Client, error) {
	c, err := parse(cn.Config)
	if err != nil {
		return nil, err
	}
	if cn.Secret == "" {
		return nil, provider.Permanent("the BMC password secret is required", nil)
	}
	addr, err := resolve(ctx, c.host)
	if err != nil {
		return nil, err
	}
	cl, err := client.NewClient(addr, c.port, c.user, cn.Secret)
	if err != nil {
		return nil, provider.Permanent("ipmi client", err)
	}
	cl.WithInterface(client.InterfaceLanplus).WithTimeout(c.timeout).WithMaxPrivilegeLevel(types.PrivilegeLevelOperator)
	if c.cipherSuite != 0 {
		cl.WithCipherSuiteID(types.CipherSuiteID(c.cipherSuite))
	}
	if err := cl.Connect(ctx); err != nil {
		msg := err.Error()
		switch {
		case strings.Contains(msg, "RAKP") || strings.Contains(msg, "authentication") || strings.Contains(msg, "Unauthorized"):
			return nil, provider.Permanent("BMC authentication failed (user, password or privilege)", errors.New("rakp authentication failed"))
		case strings.Contains(msg, "timeout") || strings.Contains(msg, "i/o"):
			return nil, provider.Transient("BMC did not answer on "+net.JoinHostPort(addr, strconv.Itoa(c.port))+"/udp", err)
		}
		return nil, provider.Transient("IPMI session", err)
	}
	return cl, nil
}

func closeQuietly(cl *client.Client) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = cl.Close(ctx)
}

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	return provider.Capabilities{
		Name: Name, DisplayName: "IPMI BMC", Category: "infrastructure", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"OpenIPMI 2.0.33 ipmi_sim (IPMI 2.0 LAN, RMCP+ cipher suites 3 and 17)"}, Discover: provider.Supported,
		Config: []provider.ParamSpec{{Name: "host", Type: "string", Required: true, Description: "BMC address"},
			{Name: "port", Type: "int", Default: 623},
			{Name: "user", Type: "string", Required: true, Description: "BMC account with operator privilege (the password is the secret)"},
			{Name: "cipher_suite", Type: "int", Default: 0, Description: "RMCP+ cipher suite: 3, 8, 12 or 17; 0 negotiates the strongest the BMC offers"},
			{Name: "timeout_s", Type: "int", Default: 5}},
		SecretHint: "The BMC account's password, stored as a secret reference. Use an operator account, not the BMC administrator.",
		Operations: []provider.OperationSpec{
			{Name: "ipmi.power", Title: "Chassis power action", Support: provider.Supported, BaseRisk: "high", Destructive: true, Idempotent: false, PlanExact: true,
				Description: "Sends Chassis Control (power up, power down, soft shutdown via ACPI, power cycle or hard reset). Verified only when the chassis power state reaches the expected state within the wait; cycle and reset can only be verified as on.",
				Rollback:    "a power action is not reversible; power the machine on again if needed",
				Params:      []provider.ParamSpec{{Name: "action", Type: "string", Required: true, Enum: actions}}},
			{Name: "ipmi.set_boot_device", Title: "Set boot device", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "Sets the boot flags (device, next boot only or persistent, legacy or EFI) and reads the device selector back.",
				Rollback:    "set the previous device recorded in the plan",
				Undo:        provider.UndoBy("ipmi.set_boot_device", "device=$fact:previous_device", "persistent=$fact:previous_persistent", "efi=$?param:efi"),
				Params: []provider.ParamSpec{{Name: "device", Type: "string", Required: true, Enum: deviceNames()},
					{Name: "persistent", Type: "bool", Default: false}, {Name: "efi", Type: "bool", Default: false}}},
		},
		Limitations: []string{"IPMI 2.0 over LAN (RMCP+) only: IPMI 1.5 sessions, serial-over-LAN and in-band (/dev/ipmi) access are not offered.",
			"Sensors, FRU inventory and SEL entries are not read; discovery reports the BMC identity, chassis state and SEL fill level.",
			"Only the boot device selector is verified; whether a BMC keeps the persistent and EFI flags is not read back.",
			"Firmware updates, user and network configuration of the BMC are not implemented.",
			"Tested against the OpenIPMI simulator (ipmi_sim) driving a simulated host, not a physical server."},
		CatalogIDs: []string{"CAP-INT-012", "CAP-INF-002"},
	}
}

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := parse(m)
	return err
}

// Health opens a session and reads the device id.
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	cl, err := session(ctx, cn)
	if err != nil {
		return err
	}
	defer closeQuietly(cl)
	if _, err := cl.GetDeviceID(ctx); err != nil {
		return provider.Transient("Get Device ID", err)
	}
	return nil
}

func ref(cn provider.Connection) string {
	c, _ := parse(cn.Config)
	return "ipmi://" + net.JoinHostPort(strings.Trim(c.host, "[]"), strconv.Itoa(c.port))
}

func powerName(on bool) string {
	if on {
		return "on"
	}
	return "off"
}

// Discover reports the BMC and its chassis.
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	cl, err := session(ctx, cn)
	if err != nil {
		return nil, err
	}
	defer closeQuietly(cl)
	dev, err := cl.GetDeviceID(ctx)
	if err != nil {
		return nil, provider.Transient("Get Device ID", err)
	}
	st, err := cl.GetChassisStatus(ctx)
	if err != nil {
		return nil, provider.Transient("Get Chassis Status", err)
	}
	root := ref(cn)
	o := &provider.Observation{ObservedAt: time.Now().UTC()}
	bmcAttrs := map[string]any{"manufacturer_id": dev.ManufacturerID, "product_id": dev.ProductID, "device_id": dev.DeviceID, "device_revision": dev.DeviceRevision,
		"firmware": fmt.Sprintf("%d.%02x", dev.MajorFirmwareRevision, dev.MinorFirmwareRevision), "ipmi_version": fmt.Sprintf("%d.%d", dev.MajorIPMIVersion, dev.MinorIPMIVersion),
		"supports_sel": dev.AdditionalDeviceSupport.SupportSEL, "supports_sdr": dev.AdditionalDeviceSupport.SupportSDRRepo, "supports_fru": dev.AdditionalDeviceSupport.SupportFRUInventory}
	bmcState := map[string]any{"available": dev.DeviceAvailable}
	if dev.AdditionalDeviceSupport.SupportSEL {
		if sel, err := cl.GetSELInfo(ctx); err == nil {
			bmcState["sel_entries"], bmcState["sel_free_bytes"] = sel.Entries, sel.FreeBytes
		}
	}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "ipmi.bmc", Name: strings.TrimPrefix(root, "ipmi://"), ProviderRef: root, Attrs: bmcAttrs, ObservedState: bmcState})
	chRef := root + "/chassis"
	chState := map[string]any{"power_state": powerName(st.PowerIsOn), "power_fault": st.PowerFault, "power_control_fault": st.PowerControlFault,
		"power_overload": st.PowerOverload, "interlock": st.InterLock, "intrusion": st.ChassisIntrusionActive, "cooling_fault": st.CollingFanFault,
		"drive_fault": st.DriveFault, "power_restore_policy": fmt.Sprint(st.PowerRestorePolicy)}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "ipmi.chassis", Name: "chassis", ProviderRef: chRef, ObservedState: chState})
	o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: root, DstRef: chRef, Type: "manages", Method: provider.MethodObservedConfig, Confidence: 1})
	return o, nil
}

type bootReq struct {
	device     string
	persistent bool
	efi        bool
}

func parseBoot(r provider.ChangeRequest) (bootReq, error) {
	b := bootReq{device: provider.StringParam(r.Params, "device"), persistent: provider.BoolParam(r.Params, "persistent", false), efi: provider.BoolParam(r.Params, "efi", false)}
	if _, ok := devices[b.device]; !ok {
		return b, provider.Business("device must be one of %s", strings.Join(deviceNames(), ", "))
	}
	return b, nil
}

func deviceName(s types.BootDeviceSelector) string {
	for k, v := range devices {
		if v == s {
			return k
		}
	}
	return fmt.Sprintf("0x%02x", uint8(s))
}

func bootFlags(ctx context.Context, cl *client.Client) (*types.BootOptionParam_BootFlags, error) {
	f := &types.BootOptionParam_BootFlags{}
	if err := cl.GetSystemBootOptionsParamFor(ctx, f); err != nil {
		return nil, provider.Transient("Get System Boot Options", err)
	}
	return f, nil
}

// Plan reads the current state and describes the exact command.
func (p *Provider) Plan(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	var b bootReq
	switch r.Operation {
	case "ipmi.power":
		if !slices.Contains(actions, provider.StringParam(r.Params, "action")) {
			return nil, provider.Business("action must be one of %s", strings.Join(actions, ", "))
		}
	case "ipmi.set_boot_device":
		var err error
		if b, err = parseBoot(r); err != nil {
			return nil, err
		}
	default:
		return nil, provider.Business("unknown operation %q", r.Operation)
	}
	cl, err := session(ctx, cn)
	if err != nil {
		return nil, err
	}
	defer closeQuietly(cl)
	target := ref(cn) + "/chassis"
	st, err := cl.GetChassisStatus(ctx)
	if err != nil {
		return nil, provider.Transient("Get Chassis Status", err)
	}
	cur := powerName(st.PowerIsOn)
	if r.Operation == "ipmi.power" {
		a := provider.StringParam(r.Params, "action")
		want := powerName(expectedOn(a))
		pl := &provider.Plan{Exact: true, TargetRef: target, Facts: map[string]any{"power_state": cur, "expected_power_state": want, "power_fault": st.PowerFault}}
		if (a == "on" && st.PowerIsOn) || ((a == "off" || a == "soft_off") && !st.PowerIsOn) {
			pl.Noop = true
			pl.Changes = []provider.PlannedChange{{Action: "noop", Type: "ipmi.chassis", ProviderRef: target, Detail: "already " + cur}}
			return pl, nil
		}
		if (a == "cycle" || a == "reset") && !st.PowerIsOn {
			return nil, provider.Business("the chassis is off; %s needs it on (use action on)", a)
		}
		pl.Statements = []string{"Chassis Control: " + controlName(a)}
		pl.Changes = []provider.PlannedChange{{Action: "update", Type: "ipmi.chassis", ProviderRef: target, Detail: fmt.Sprintf("power %s: %s -> %s", a, cur, want)}}
		if a != "on" {
			pl.Warnings = append(pl.Warnings, "everything running on this machine stops; off, cycle and reset do not let the operating system shut down cleanly (soft_off asks it to)")
		}
		return pl, nil
	}
	f, err := bootFlags(ctx, cl)
	if err != nil {
		return nil, err
	}
	prev := deviceName(f.BootDeviceSelector)
	pl := &provider.Plan{Exact: true, TargetRef: target, Facts: map[string]any{"previous_device": prev, "previous_persistent": f.Persist, "power_state": cur}}
	if prev == b.device && f.Persist == b.persistent {
		pl.Noop = true
		pl.Changes = []provider.PlannedChange{{Action: "noop", Type: "ipmi.chassis", ProviderRef: target, Detail: "boot device already " + b.device}}
		return pl, nil
	}
	pl.Statements = []string{fmt.Sprintf("Set System Boot Options: boot flags device=%s persistent=%v efi=%v", b.device, b.persistent, b.efi)}
	pl.Changes = []provider.PlannedChange{{Action: "update", Type: "ipmi.chassis", ProviderRef: target, Detail: fmt.Sprintf("boot device %s -> %s", prev, b.device)}}
	if b.persistent {
		pl.Warnings = append(pl.Warnings, "a persistent boot device applies to every boot until it is changed again")
	}
	return pl, nil
}

func controlName(a string) string {
	return map[string]string{"on": "power up", "off": "power down", "soft_off": "soft shutdown (ACPI)", "cycle": "power cycle", "reset": "hard reset"}[a]
}

var controls = map[string]chassis.ChassisControl{"on": chassis.ChassisControlPowerUp, "off": chassis.ChassisControlPowerDown,
	"soft_off": chassis.ChassisControlSoftShutdown, "cycle": chassis.ChassisControlPowerCycle, "reset": chassis.ChassisControlHardReset}

// Apply sends the command.
func (p *Provider) Apply(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	pl, err := p.Plan(ctx, cn, r)
	if err != nil {
		return nil, err
	}
	if pl.Noop {
		return &provider.ApplyResult{Applied: false, Output: []string{pl.Changes[0].Detail}}, nil
	}
	cl, err := session(ctx, cn)
	if err != nil {
		return nil, err
	}
	defer closeQuietly(cl)
	switch r.Operation {
	case "ipmi.power":
		a := provider.StringParam(r.Params, "action")
		if _, err := cl.ChassisControl(ctx, controls[a]); err != nil {
			return nil, provider.Transient("Chassis Control", err)
		}
		return &provider.ApplyResult{Applied: true, Output: []string{"Chassis Control " + controlName(a) + " accepted by the BMC"}}, nil
	default:
		b, _ := parseBoot(r)
		bt := types.BIOSBootTypeLegacy
		if b.efi {
			bt = types.BIOSBootTypeEFI
		}
		if err := cl.SetBootDevice(ctx, devices[b.device], bt, b.persistent); err != nil {
			return nil, provider.Transient("Set System Boot Options", err)
		}
		return &provider.ApplyResult{Applied: true, Output: []string{pl.Changes[0].Detail}}, nil
	}
}

// Verify reads the chassis back; power actions are polled until the expected state.
func (p *Provider) Verify(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	cl, err := session(ctx, cn)
	if err != nil {
		return nil, err
	}
	defer closeQuietly(cl)
	var ok bool
	var name, detail string
	switch r.Operation {
	case "ipmi.power":
		want := expectedOn(provider.StringParam(r.Params, "action"))
		deadline := time.Now().Add(p.PowerWait)
		var on bool
		for {
			st, err := cl.GetChassisStatus(ctx)
			if err != nil {
				return nil, provider.Transient("Get Chassis Status", err)
			}
			on = st.PowerIsOn
			if on == want || time.Now().After(deadline) {
				break
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Second):
			}
		}
		ok, name, detail = on == want, "chassis power reached "+powerName(want), fmt.Sprintf("power %s after up to %s", powerName(on), p.PowerWait)
	case "ipmi.set_boot_device":
		b, err := parseBoot(r)
		if err != nil {
			return nil, err
		}
		f, err := bootFlags(ctx, cl)
		if err != nil {
			return nil, err
		}
		got := deviceName(f.BootDeviceSelector)
		ok, name, detail = got == b.device, "boot device read back", fmt.Sprintf("%s, wanted %s (persistent and EFI flags are not verified)", got, b.device)
	default:
		return nil, provider.Business("unknown operation %q", r.Operation)
	}
	out := provider.Verified
	if !ok {
		out = provider.VerifyFailed
	}
	return &provider.VerifyResult{Outcome: out, Checks: []provider.Check{{Name: name, Passed: ok, Detail: detail}}}, nil
}
