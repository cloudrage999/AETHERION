// Package zabbix is the first-party Zabbix provider (CAP-INT-040). It discovers hosts, host
// groups, active problems and maintenance periods through the JSON-RPC API, and manages
// maintenance windows and host monitoring status with verification. Maintenance is how
// AETHERION suppresses Zabbix alerting during a planned change window.
package zabbix

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/restclient"
)

// Name is the provider identifier.
const Name = "zabbix"

// MaxMaintenance bounds a maintenance window; long windows hide real incidents.
const MaxMaintenance = 7 * 24 * time.Hour

// Provider implements provider.Provider for Zabbix.
type Provider struct{}

// New returns a provider.
func New() *Provider { return &Provider{} }

var nameRe = regexp.MustCompile(`^[\pL\pN][\pL\pN ._:/-]{0,127}$`)

type api struct{ c *restclient.Client }

func client(cn provider.Connection) (*api, error) {
	c, err := restclient.New(provider.StringParam(cn.Config, "url"), provider.BoolParam(cn.Config, "allow_http", false))
	if err != nil {
		return nil, err
	}
	c.Bearer = cn.Secret
	return &api{c}, nil
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    string `json:"data"`
}

// call invokes one JSON-RPC method. Authentication failures are reported as auth errors.
func (a *api) call(ctx context.Context, method string, params any, out any) error {
	var resp struct {
		Result json.RawMessage `json:"result"`
		Error  *rpcError       `json:"error"`
	}
	a.c.Header = map[string]string{"Content-Type": "application/json-rpc"}
	if _, err := a.c.Do(ctx, "POST", "/api_jsonrpc.php", map[string]any{"jsonrpc": "2.0", "method": method, "params": params, "id": 1}, &resp); err != nil {
		return err
	}
	if resp.Error != nil {
		msg := resp.Error.Message + ": " + resp.Error.Data
		if strings.Contains(resp.Error.Data, "Not authorized") || strings.Contains(resp.Error.Data, "Session terminated") || strings.Contains(resp.Error.Data, "API token") {
			return provider.WithCode(provider.Permanent("Zabbix refused the API token: "+msg, nil), provider.CodeAuth)
		}
		if strings.Contains(resp.Error.Data, "No permissions") {
			return provider.WithCode(provider.Permanent(msg, nil), provider.CodeAuth)
		}
		return provider.Business("Zabbix %s: %s", method, msg)
	}
	if out != nil {
		if err := json.Unmarshal(resp.Result, out); err != nil {
			return provider.Transient("unreadable Zabbix response", err)
		}
	}
	return nil
}

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	return provider.Capabilities{
		Name: Name, DisplayName: "Zabbix", Category: "observability", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"Zabbix 7.0 LTS"}, Discover: provider.Supported,
		Config: []provider.ParamSpec{{Name: "url", Type: "string", Required: true, Description: "Frontend base URL (the API is <url>/api_jsonrpc.php)"},
			{Name: "allow_http", Type: "bool", Default: false}},
		SecretHint: "A Zabbix API token (Users > API tokens) of a user with write access to the hosts AETHERION manages, stored as a secret reference.",
		Operations: []provider.OperationSpec{
			{Name: "zabbix.create_maintenance", Title: "Create maintenance window", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "Creates a one-time maintenance period (with or without data collection) for the given hosts or host groups, starting now, for at most 7 days. The plan lists the problems that are active on those hosts. A maintenance with the same name makes the plan a noop.",
				Rollback:    "zabbix.delete_maintenance with the same name",
				Undo:        provider.UndoBy("zabbix.delete_maintenance", "name"),
				Params: []provider.ParamSpec{{Name: "name", Type: "string", Required: true}, {Name: "hosts", Type: "array", Description: "Host technical names"},
					{Name: "host_groups", Type: "array", Description: "Host group names"}, {Name: "duration_minutes", Type: "int", Required: true},
					{Name: "collect_data", Type: "bool", Default: true}, {Name: "description", Type: "string", Required: true}}},
			{Name: "zabbix.delete_maintenance", Title: "Delete maintenance window", Support: provider.Supported, BaseRisk: "low", Idempotent: true, PlanExact: true,
				Description: "Deletes a maintenance period by name so alerting resumes.", Rollback: "create it again",
				Params: []provider.ParamSpec{{Name: "name", Type: "string", Required: true}}},
			{Name: "zabbix.set_host_status", Title: "Enable or disable host monitoring", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "Sets a host to monitored or unmonitored; verified by reading the host back.", Rollback: "set the previous status recorded in the plan",
				Undo:   provider.UndoBy("zabbix.set_host_status", "host", "monitored=$fact:previous_monitored"),
				Params: []provider.ParamSpec{{Name: "host", Type: "string", Required: true}, {Name: "monitored", Type: "bool", Required: true}}},
		},
		Limitations: []string{"Only one-time maintenance periods; recurring periods are discovered but not created.", "Templates, items, triggers and actions are read-only (not managed).",
			"Problem lists stop at 500 per discovery.", "Tested against Zabbix 7.0 with API tokens; older versions without Bearer authentication are not supported."},
		CatalogIDs: []string{"CAP-INT-040"},
	}
}

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := client(provider.Connection{Config: m})
	return err
}

// Health reads the API version (no auth) and then the hosts the token may see.
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	a, err := client(cn)
	if err != nil {
		return err
	}
	var v string
	saved := a.c.Bearer
	a.c.Bearer = "" // apiinfo.version must be called without authentication
	if err := a.call(ctx, "apiinfo.version", map[string]any{}, &v); err != nil {
		return err
	}
	a.c.Bearer = saved
	if !strings.HasPrefix(v, "6.") && !strings.HasPrefix(v, "7.") {
		return provider.Permanent("unsupported Zabbix API version "+v, nil)
	}
	return a.call(ctx, "host.get", map[string]any{"output": []string{"hostid"}, "limit": 1}, nil)
}

type host struct {
	ID          string `json:"hostid"`
	Host        string `json:"host"`
	Name        string `json:"name"`
	Status      string `json:"status"` // 0 monitored, 1 unmonitored
	Maintenance string `json:"maintenance_status"`
	Groups      []struct {
		ID   string `json:"groupid"`
		Name string `json:"name"`
	} `json:"hostgroups"`
	Interfaces []struct {
		IP        string `json:"ip"`
		DNS       string `json:"dns"`
		Port      string `json:"port"`
		Type      string `json:"type"`
		Available string `json:"available"`
	} `json:"interfaces"`
}

type maintenance struct {
	ID          string `json:"maintenanceid"`
	Name        string `json:"name"`
	ActiveSince string `json:"active_since"`
	ActiveTill  string `json:"active_till"`
	Description string `json:"description"`
	Type        string `json:"maintenance_type"`
	Hosts       []struct {
		ID   string `json:"hostid"`
		Host string `json:"host"`
	} `json:"hosts"`
	Groups []struct {
		ID   string `json:"groupid"`
		Name string `json:"name"`
	} `json:"hostgroups"`
}

type problem struct {
	EventID  string `json:"eventid"`
	ObjectID string `json:"objectid"`
	Name     string `json:"name"`
	Severity string `json:"severity"`
	Clock    string `json:"clock"`
	Acked    string `json:"acknowledged"`
}

var severities = []string{"not_classified", "information", "warning", "average", "high", "disaster"}

func severity(s string) string {
	i, _ := strconv.Atoi(s)
	if i >= 0 && i < len(severities) {
		return severities[i]
	}
	return s
}

func unix(s string) time.Time {
	n, _ := strconv.ParseInt(s, 10, 64)
	return time.Unix(n, 0).UTC()
}

// Discover reads hosts, groups, active problems and maintenance periods.
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	a, err := client(cn)
	if err != nil {
		return nil, err
	}
	var hosts []host
	if err := a.call(ctx, "host.get", map[string]any{"output": []string{"hostid", "host", "name", "status", "maintenance_status"},
		"selectHostGroups": []string{"groupid", "name"}, "selectInterfaces": []string{"ip", "dns", "port", "type", "available"}}, &hosts); err != nil {
		return nil, err
	}
	u, _ := url.Parse(a.c.Base)
	root := "zabbix://" + u.Host
	o := &provider.Observation{ObservedAt: time.Now().UTC()}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "zabbix.server", Name: u.Host, ProviderRef: root})
	rel := func(src, dst, typ string) {
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: src, DstRef: dst, Type: typ, Method: provider.MethodObservedConfig, Confidence: 1})
	}
	groups := map[string]string{}
	triggerHost := map[string]string{}
	for _, h := range hosts {
		ref := root + "/host/" + h.ID
		addrs := []string{}
		avail := "unknown"
		for _, i := range h.Interfaces {
			addr := i.IP
			if addr == "" {
				addr = i.DNS
			}
			addrs = append(addrs, addr+":"+i.Port)
			switch i.Available {
			case "1":
				avail = "available"
			case "2":
				if avail != "available" {
					avail = "unavailable"
				}
			}
		}
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "zabbix.host", Name: h.Host, ProviderRef: ref,
			Attrs:         map[string]any{"visible_name": h.Name, "interfaces": addrs},
			ObservedState: map[string]any{"monitored": h.Status == "0", "in_maintenance": h.Maintenance == "1", "availability": avail}})
		rel(root, ref, "monitors")
		for _, g := range h.Groups {
			groups[g.ID] = g.Name
			rel(root+"/group/"+g.ID, ref, "contains")
		}
	}
	for id, name := range groups {
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "zabbix.host_group", Name: name, ProviderRef: root + "/group/" + id})
	}
	var probs []problem
	if err := a.call(ctx, "problem.get", map[string]any{"output": []string{"eventid", "objectid", "name", "severity", "clock", "acknowledged"},
		"recent": false, "sortfield": []string{"eventid"}, "sortorder": "DESC", "limit": 500}, &probs); err != nil {
		return nil, err
	}
	if len(probs) > 0 {
		ids := []string{}
		for _, pr := range probs {
			ids = append(ids, pr.ObjectID)
		}
		var trig []struct {
			ID    string `json:"triggerid"`
			Hosts []struct {
				ID string `json:"hostid"`
			} `json:"hosts"`
		}
		if err := a.call(ctx, "trigger.get", map[string]any{"output": []string{"triggerid"}, "triggerids": ids, "selectHosts": []string{"hostid"}}, &trig); err != nil {
			return nil, err
		}
		for _, t := range trig {
			if len(t.Hosts) > 0 {
				triggerHost[t.ID] = t.Hosts[0].ID
			}
		}
	}
	for _, pr := range probs {
		ref := root + "/problem/" + pr.EventID
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "zabbix.problem", Name: pr.Name, ProviderRef: ref,
			Attrs: map[string]any{"severity": severity(pr.Severity), "since": unix(pr.Clock)}, ObservedState: map[string]any{"acknowledged": pr.Acked == "1"}})
		if h, ok := triggerHost[pr.ObjectID]; ok {
			rel(ref, root+"/host/"+h, "affects")
		}
	}
	var ms []maintenance
	if err := a.call(ctx, "maintenance.get", map[string]any{"output": "extend", "selectHosts": []string{"hostid"}, "selectHostGroups": []string{"groupid"}}, &ms); err != nil {
		return nil, err
	}
	now := time.Now()
	for _, m := range ms {
		ref := root + "/maintenance/" + m.ID
		active := now.After(unix(m.ActiveSince)) && now.Before(unix(m.ActiveTill))
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "zabbix.maintenance", Name: m.Name, ProviderRef: ref,
			Attrs:         map[string]any{"description": m.Description, "collect_data": m.Type == "0", "active_since": unix(m.ActiveSince), "active_till": unix(m.ActiveTill)},
			ObservedState: map[string]any{"active": active}})
		for _, h := range m.Hosts {
			rel(ref, root+"/host/"+h.ID, "suppresses")
		}
		for _, g := range m.Groups {
			rel(ref, root+"/group/"+g.ID, "suppresses")
		}
	}
	return o, nil
}

func (a *api) maintenanceByName(ctx context.Context, name string) (*maintenance, error) {
	var ms []maintenance
	if err := a.call(ctx, "maintenance.get", map[string]any{"output": "extend", "filter": map[string]any{"name": name},
		"selectHosts": []string{"hostid", "host"}, "selectHostGroups": []string{"groupid", "name"}}, &ms); err != nil {
		return nil, err
	}
	if len(ms) == 0 {
		return nil, nil
	}
	return &ms[0], nil
}

func (a *api) hostByName(ctx context.Context, name string) (*host, error) {
	var hs []host
	if err := a.call(ctx, "host.get", map[string]any{"output": []string{"hostid", "host", "name", "status"}, "filter": map[string]any{"host": name}}, &hs); err != nil {
		return nil, err
	}
	if len(hs) == 0 {
		return nil, provider.WithCode(provider.Business("host %s does not exist (or the token cannot see it)", name), provider.CodeNotFound)
	}
	return &hs[0], nil
}

type maintReq struct {
	name, description string
	hosts, groups     []string
	duration          time.Duration
	collect           bool
}

func strList(v any) []string {
	var out []string
	switch x := v.(type) {
	case []string:
		out = x
	case []any:
		for _, e := range x {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
	}
	return out
}

func parseMaint(r provider.ChangeRequest) (maintReq, error) {
	m := maintReq{name: strings.TrimSpace(provider.StringParam(r.Params, "name")), description: strings.TrimSpace(provider.StringParam(r.Params, "description")),
		hosts: strList(r.Params["hosts"]), groups: strList(r.Params["host_groups"]), collect: provider.BoolParam(r.Params, "collect_data", true),
		duration: time.Duration(provider.IntParam(r.Params, "duration_minutes", 0)) * time.Minute}
	switch {
	case !nameRe.MatchString(m.name):
		return m, provider.Business("name must be 1-128 letters, digits, spaces or ._:/-")
	case m.description == "" || len(m.description) > 1000:
		return m, provider.Business("a description explaining the maintenance is required")
	case len(m.hosts)+len(m.groups) == 0 || len(m.hosts)+len(m.groups) > 100:
		return m, provider.Business("name 1-100 hosts or host groups")
	case m.duration < 5*time.Minute || m.duration > MaxMaintenance:
		return m, provider.Business("duration_minutes must be between 5 and %d", int(MaxMaintenance.Minutes()))
	}
	sort.Strings(m.hosts)
	sort.Strings(m.groups)
	return m, nil
}

// resolve turns host and group names into ids, failing on any unknown name.
func (a *api) resolve(ctx context.Context, m maintReq) ([]string, []string, error) {
	var hostIDs, groupIDs []string
	if len(m.hosts) > 0 {
		var hs []host
		if err := a.call(ctx, "host.get", map[string]any{"output": []string{"hostid", "host"}, "filter": map[string]any{"host": m.hosts}}, &hs); err != nil {
			return nil, nil, err
		}
		found := map[string]string{}
		for _, h := range hs {
			found[h.Host] = h.ID
		}
		for _, n := range m.hosts {
			id, ok := found[n]
			if !ok {
				return nil, nil, provider.WithCode(provider.Business("host %s does not exist (or the token cannot see it)", n), provider.CodeNotFound)
			}
			hostIDs = append(hostIDs, id)
		}
	}
	if len(m.groups) > 0 {
		var gs []struct {
			ID   string `json:"groupid"`
			Name string `json:"name"`
		}
		if err := a.call(ctx, "hostgroup.get", map[string]any{"output": []string{"groupid", "name"}, "filter": map[string]any{"name": m.groups}}, &gs); err != nil {
			return nil, nil, err
		}
		found := map[string]string{}
		for _, g := range gs {
			found[g.Name] = g.ID
		}
		for _, n := range m.groups {
			id, ok := found[n]
			if !ok {
				return nil, nil, provider.WithCode(provider.Business("host group %s does not exist", n), provider.CodeNotFound)
			}
			groupIDs = append(groupIDs, id)
		}
	}
	return hostIDs, groupIDs, nil
}

// activeProblems lists problems on the given hosts and groups.
func (a *api) activeProblems(ctx context.Context, hostIDs, groupIDs []string) ([]string, error) {
	q := map[string]any{"output": []string{"eventid", "name", "severity"}, "limit": 100}
	if len(hostIDs) > 0 {
		q["hostids"] = hostIDs
	}
	if len(groupIDs) > 0 {
		q["groupids"] = groupIDs
	}
	var probs []problem
	if err := a.call(ctx, "problem.get", q, &probs); err != nil {
		return nil, err
	}
	out := []string{}
	for _, pr := range probs {
		out = append(out, fmt.Sprintf("%s (%s)", pr.Name, severity(pr.Severity)))
	}
	return out, nil
}

// Plan reads current state.
func (p *Provider) Plan(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	a, err := client(cn)
	if err != nil {
		return nil, err
	}
	u, _ := url.Parse(a.c.Base)
	root := "zabbix://" + u.Host
	switch r.Operation {
	case "zabbix.create_maintenance":
		m, err := parseMaint(r)
		if err != nil {
			return nil, err
		}
		ref := root + "/maintenance/" + m.name
		if ex, err := a.maintenanceByName(ctx, m.name); err != nil {
			return nil, err
		} else if ex != nil {
			return &provider.Plan{Exact: true, Noop: true, TargetRef: ref, Facts: map[string]any{"maintenance_id": ex.ID, "active_till": unix(ex.ActiveTill)},
				Changes: []provider.PlannedChange{{Action: "noop", Type: "zabbix.maintenance", ProviderRef: ref, Detail: "exists"}}}, nil
		}
		hostIDs, groupIDs, err := a.resolve(ctx, m)
		if err != nil {
			return nil, err
		}
		probs, err := a.activeProblems(ctx, hostIDs, groupIDs)
		if err != nil {
			return nil, err
		}
		pl := &provider.Plan{Exact: true, TargetRef: ref, Facts: map[string]any{"active_problems": probs, "duration": m.duration.String(), "collect_data": m.collect},
			Statements: []string{fmt.Sprintf("maintenance.create %q hosts=%v groups=%v for %s", m.name, m.hosts, m.groups, m.duration)},
			Changes:    []provider.PlannedChange{{Action: "create", Type: "zabbix.maintenance", ProviderRef: ref, Detail: fmt.Sprintf("%d host(s), %d group(s) for %s", len(m.hosts), len(m.groups), m.duration)}}}
		pl.Warnings = append(pl.Warnings, "Zabbix sends no problem notifications for these hosts while the maintenance is active")
		if len(probs) > 0 {
			pl.Warnings = append(pl.Warnings, fmt.Sprintf("%d problem(s) are active on these hosts now", len(probs)))
		}
		if !m.collect {
			pl.Warnings = append(pl.Warnings, "data collection stops too, so the window leaves a gap in the history")
		}
		return pl, nil
	case "zabbix.delete_maintenance":
		name := strings.TrimSpace(provider.StringParam(r.Params, "name"))
		if !nameRe.MatchString(name) {
			return nil, provider.Business("name must be a maintenance name")
		}
		ref := root + "/maintenance/" + name
		ex, err := a.maintenanceByName(ctx, name)
		if err != nil {
			return nil, err
		}
		if ex == nil {
			return &provider.Plan{Exact: true, Noop: true, TargetRef: ref, Changes: []provider.PlannedChange{{Action: "noop", Type: "zabbix.maintenance", ProviderRef: ref, Detail: "already absent"}}}, nil
		}
		return &provider.Plan{Exact: true, TargetRef: ref, Facts: map[string]any{"maintenance_id": ex.ID, "description": ex.Description},
			Statements: []string{"maintenance.delete " + ex.ID}, Changes: []provider.PlannedChange{{Action: "delete", Type: "zabbix.maintenance", ProviderRef: ref}}}, nil
	case "zabbix.set_host_status":
		h, err := a.hostByName(ctx, provider.StringParam(r.Params, "host"))
		if err != nil {
			return nil, err
		}
		want := provider.BoolParam(r.Params, "monitored", true)
		ref := root + "/host/" + h.ID
		pl := &provider.Plan{Exact: true, TargetRef: ref, Facts: map[string]any{"previous_monitored": h.Status == "0"}}
		if (h.Status == "0") == want {
			pl.Noop = true
			pl.Changes = []provider.PlannedChange{{Action: "noop", Type: "zabbix.host", ProviderRef: ref, Detail: "already as requested"}}
			return pl, nil
		}
		pl.Statements = []string{fmt.Sprintf("host.update %s status=%s", h.ID, map[bool]string{true: "0", false: "1"}[want])}
		pl.Changes = []provider.PlannedChange{{Action: "update", Type: "zabbix.host", ProviderRef: ref, Detail: fmt.Sprintf("monitored %v -> %v", h.Status == "0", want)}}
		if !want {
			pl.Warnings = append(pl.Warnings, "an unmonitored host raises no problems at all until it is enabled again")
		}
		return pl, nil
	}
	return nil, provider.Business("unknown operation %q", r.Operation)
}

// Apply performs the change.
func (p *Provider) Apply(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	pl, err := p.Plan(ctx, cn, r)
	if err != nil {
		return nil, err
	}
	if pl.Noop {
		return &provider.ApplyResult{Applied: false, Output: []string{pl.Changes[0].Detail}}, nil
	}
	a, _ := client(cn)
	switch r.Operation {
	case "zabbix.create_maintenance":
		m, _ := parseMaint(r)
		hostIDs, groupIDs, err := a.resolve(ctx, m)
		if err != nil {
			return nil, err
		}
		now := time.Now().Unix()
		end := now + int64(m.duration.Seconds())
		mtype := 0
		if !m.collect {
			mtype = 1
		}
		params := map[string]any{"name": m.name, "description": m.description, "active_since": now, "active_till": end, "maintenance_type": mtype,
			"timeperiods": []any{map[string]any{"timeperiod_type": 0, "start_date": now, "period": int64(m.duration.Seconds())}}}
		if len(hostIDs) > 0 {
			hs := []any{}
			for _, id := range hostIDs {
				hs = append(hs, map[string]any{"hostid": id})
			}
			params["hosts"] = hs
		}
		if len(groupIDs) > 0 {
			gs := []any{}
			for _, id := range groupIDs {
				gs = append(gs, map[string]any{"groupid": id})
			}
			params["groups"] = gs
		}
		var out struct {
			IDs []string `json:"maintenanceids"`
		}
		if err := a.call(ctx, "maintenance.create", params, &out); err != nil {
			return nil, err
		}
		return &provider.ApplyResult{Applied: true, Output: []string{fmt.Sprintf("maintenance %s until %s", strings.Join(out.IDs, ","), time.Unix(end, 0).UTC().Format(time.RFC3339))}}, nil
	case "zabbix.delete_maintenance":
		if err := a.call(ctx, "maintenance.delete", []string{pl.Facts["maintenance_id"].(string)}, nil); err != nil {
			return nil, err
		}
		return &provider.ApplyResult{Applied: true, Output: []string{"maintenance deleted"}}, nil
	case "zabbix.set_host_status":
		h, err := a.hostByName(ctx, provider.StringParam(r.Params, "host"))
		if err != nil {
			return nil, err
		}
		st := "1"
		if provider.BoolParam(r.Params, "monitored", true) {
			st = "0"
		}
		if err := a.call(ctx, "host.update", map[string]any{"hostid": h.ID, "status": st}, nil); err != nil {
			return nil, err
		}
		return &provider.ApplyResult{Applied: true, Output: []string{pl.Changes[0].Detail}}, nil
	}
	return nil, provider.Business("unknown operation %q", r.Operation)
}

// Verify reads the maintenance or host back.
func (p *Provider) Verify(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	a, err := client(cn)
	if err != nil {
		return nil, err
	}
	var checks []provider.Check
	switch r.Operation {
	case "zabbix.create_maintenance":
		m, err := parseMaint(r)
		if err != nil {
			return nil, err
		}
		ex, err := a.maintenanceByName(ctx, m.name)
		if err != nil {
			return nil, err
		}
		if ex == nil {
			checks = append(checks, provider.Check{Name: "maintenance exists", Passed: false})
			break
		}
		var gotHosts, gotGroups []string
		for _, h := range ex.Hosts {
			gotHosts = append(gotHosts, h.Host)
		}
		for _, g := range ex.Groups {
			gotGroups = append(gotGroups, g.Name)
		}
		sort.Strings(gotHosts)
		sort.Strings(gotGroups)
		now := time.Now()
		checks = append(checks,
			provider.Check{Name: "maintenance exists", Passed: true, Detail: ex.ID},
			provider.Check{Name: "covers the requested hosts and groups", Passed: slices.Equal(gotHosts, m.hosts) && slices.Equal(gotGroups, m.groups),
				Detail: fmt.Sprintf("hosts %v groups %v", gotHosts, gotGroups)},
			provider.Check{Name: "is active now", Passed: !now.Before(unix(ex.ActiveSince).Add(-time.Minute)) && now.Before(unix(ex.ActiveTill)),
				Detail: "until " + unix(ex.ActiveTill).Format(time.RFC3339)})
	case "zabbix.delete_maintenance":
		ex, err := a.maintenanceByName(ctx, strings.TrimSpace(provider.StringParam(r.Params, "name")))
		if err != nil {
			return nil, err
		}
		checks = append(checks, provider.Check{Name: "maintenance is gone", Passed: ex == nil})
	case "zabbix.set_host_status":
		h, err := a.hostByName(ctx, provider.StringParam(r.Params, "host"))
		if err != nil {
			return nil, err
		}
		want := provider.BoolParam(r.Params, "monitored", true)
		checks = append(checks, provider.Check{Name: "host status read back", Passed: (h.Status == "0") == want, Detail: "status " + h.Status})
	default:
		return nil, provider.Business("unknown operation %q", r.Operation)
	}
	out := provider.Verified
	for _, c := range checks {
		if !c.Passed {
			out = provider.VerifyFailed
		}
	}
	return &provider.VerifyResult{Outcome: out, Checks: checks}, nil
}
