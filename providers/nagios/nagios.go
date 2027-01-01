// Package nagios is the first-party Nagios Core provider (CAP-INT-041). It discovers hosts,
// services, their states and scheduled downtimes through the JSON CGIs (statusjson.cgi), and
// schedules or cancels downtime and switches host notifications through the external
// command CGI (cmd.cgi). Nagios processes external commands asynchronously, so every change
// is verified by polling the status data until it shows up.
package nagios

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/netguard"
)

// Name is the provider identifier.
const Name = "nagios"

// MaxDowntime bounds a downtime window; long windows hide real incidents.
const MaxDowntime = 7 * 24 * time.Hour

// Provider implements provider.Provider for Nagios Core.
type Provider struct {
	// PollEvery and PollFor bound how long Verify waits for Nagios to process a command.
	PollEvery, PollFor time.Duration
}

// New returns a provider.
func New() *Provider { return &Provider{PollEvery: 2 * time.Second, PollFor: 90 * time.Second} }

var nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._:/@-]{0,127}$`)

type client struct {
	base, user, pass string
	dateFormat       string
	loc              *time.Location
	http             *http.Client
}

var dateLayouts = map[string]string{"us": "01-02-2006 15:04:05", "euro": "02-01-2006 15:04:05", "iso8601": "2006-01-02 15:04:05", "strict-iso8601": "2006-01-02T15:04:05"}

func newClient(cn provider.Connection) (*client, error) {
	raw := strings.TrimRight(provider.StringParam(cn.Config, "url"), "/")
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.RawQuery != "" {
		return nil, provider.Permanent("url must be the Nagios web base, for example https://nagios.example/nagios", err)
	}
	if u.Scheme == "http" && !provider.BoolParam(cn.Config, "allow_http", false) {
		return nil, provider.Permanent("plain http needs allow_http (the password would travel unencrypted)", nil)
	}
	df := provider.StringParam(cn.Config, "date_format")
	if df == "" {
		df = "us"
	}
	if _, ok := dateLayouts[df]; !ok {
		return nil, provider.Permanent("date_format must match nagios.cfg: us, euro, iso8601 or strict-iso8601", nil)
	}
	tz := provider.StringParam(cn.Config, "timezone")
	if tz == "" {
		tz = "UTC"
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return nil, provider.Permanent("timezone must be the Nagios server's IANA time zone", err)
	}
	user := provider.StringParam(cn.Config, "user")
	if user == "" {
		user = "nagiosadmin"
	}
	jar, _ := cookiejar.New(nil)
	return &client{base: raw, user: user, pass: cn.Secret, dateFormat: df, loc: loc,
		http: &http.Client{CheckRedirect: netguard.SameHostRedirect, Timeout: 30 * time.Second, Jar: jar, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, DialContext: netguard.DialContext}}}, nil
}

func (c *client) do(req *http.Request) ([]byte, error) {
	req.SetBasicAuth(c.user, c.pass)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, provider.WithCode(provider.Transient("Nagios unreachable", err), provider.CodeUnavailable)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	switch {
	case resp.StatusCode == 401 || resp.StatusCode == 403:
		return nil, provider.WithCode(provider.Permanent("Nagios refused the credentials", nil), provider.CodeAuth)
	case resp.StatusCode >= 500:
		return nil, provider.WithCode(provider.Transient(fmt.Sprintf("Nagios answered %d", resp.StatusCode), nil), provider.CodeUnavailable)
	case resp.StatusCode >= 300:
		return nil, provider.Business("Nagios answered %d", resp.StatusCode)
	}
	return b, nil
}

// status runs a statusjson.cgi query and decodes its data member.
func (c *client) status(ctx context.Context, q url.Values, out any) error {
	req, _ := http.NewRequestWithContext(ctx, "GET", c.base+"/cgi-bin/statusjson.cgi?"+q.Encode(), nil)
	b, err := c.do(req)
	if err != nil {
		return err
	}
	var env struct {
		Result struct {
			TypeCode int    `json:"type_code"`
			TypeText string `json:"type_text"`
			Message  string `json:"message"`
		} `json:"result"`
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(b, &env); err != nil {
		return provider.Transient("unreadable Nagios response (is the url the Nagios web base?)", err)
	}
	if env.Result.TypeCode != 0 {
		if m := strings.ToLower(env.Result.Message); strings.Contains(m, "does not exist") || strings.Contains(m, "not found") || strings.Contains(m, "could not be found") {
			return provider.WithCode(provider.Business("%s", env.Result.Message), provider.CodeNotFound)
		}
		return provider.Business("Nagios: %s %s", env.Result.TypeText, env.Result.Message)
	}
	return json.Unmarshal(env.Data, out)
}

// command submits one external command through cmd.cgi, with the CSRF form id it hands out.
func (c *client) command(ctx context.Context, typ int, fields url.Values) error {
	form := c.base + "/cgi-bin/cmd.cgi"
	req, _ := http.NewRequestWithContext(ctx, "GET", form+"?cmd_typ="+strconv.Itoa(typ), nil)
	if _, err := c.do(req); err != nil {
		return err
	}
	u, _ := url.Parse(form)
	var formID string
	for _, ck := range c.http.Jar.Cookies(u) {
		if ck.Name == "NagFormId" {
			formID = ck.Value
		}
	}
	if formID == "" {
		return provider.Business("Nagios did not hand out a form id (cmd.cgi CSRF protection); is this Nagios Core 4.4 or newer?")
	}
	fields.Set("nagFormId", formID)
	fields.Set("cmd_typ", strconv.Itoa(typ))
	fields.Set("cmd_mod", "2")
	fields.Set("btnSubmit", "Commit")
	req, _ = http.NewRequestWithContext(ctx, "POST", form, strings.NewReader(fields.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	b, err := c.do(req)
	if err != nil {
		return err
	}
	page := string(b)
	if strings.Contains(page, "successfully submitted") {
		return nil
	}
	msg := "the command was not accepted"
	if m := regexp.MustCompile(`(?is)class='errorMessage'>(.*?)<`).FindStringSubmatch(page); m != nil {
		msg = strings.TrimSpace(m[1])
	} else if m := regexp.MustCompile(`(?is)Error:\s*([^<]+)<`).FindStringSubmatch(page); m != nil {
		msg = strings.TrimSpace(m[1])
	}
	if strings.Contains(strings.ToLower(msg), "not authorized") {
		return provider.WithCode(provider.Permanent("Nagios: "+msg, nil), provider.CodeAuth)
	}
	return provider.Business("Nagios: %s", msg)
}

func (c *client) when(t time.Time) string { return t.In(c.loc).Format(dateLayouts[c.dateFormat]) }

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	return provider.Capabilities{
		Name: Name, DisplayName: "Nagios Core", Category: "observability", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"Nagios Core 4.5"}, Discover: provider.Supported,
		Config: []provider.ParamSpec{
			{Name: "url", Type: "string", Required: true, Description: "Nagios web base, for example https://nagios.example/nagios (CGIs at <url>/cgi-bin/)"},
			{Name: "user", Type: "string", Default: "nagiosadmin", Description: "CGI user (HTTP basic authentication)"},
			{Name: "date_format", Type: "string", Default: "us", Description: "date_format from nagios.cfg: us, euro, iso8601 or strict-iso8601"},
			{Name: "timezone", Type: "string", Default: "UTC", Description: "The Nagios server's time zone (cmd.cgi reads times in server local time)"},
			{Name: "allow_http", Type: "bool", Default: false}},
		SecretHint: "The CGI user's password, stored as a secret reference. The user needs authorized_for_all_hosts / services and command rights in cgi.cfg.",
		Operations: []provider.OperationSpec{
			{Name: "nagios.schedule_downtime", Title: "Schedule downtime", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "Schedules fixed downtime starting now for a host (and optionally one of its services) for at most 7 days, so Nagios sends no notifications. The comment identifies the downtime: an active downtime with the same comment makes the plan a noop.",
				Rollback:    "nagios.cancel_downtime with the same host, service and comment",
				Undo:        provider.UndoBy("nagios.cancel_downtime", "host", "service=$?param:service", "comment"),
				Params: []provider.ParamSpec{{Name: "host", Type: "string", Required: true}, {Name: "service", Type: "string", Description: "Service description; empty for the host itself"},
					{Name: "duration_minutes", Type: "int", Required: true}, {Name: "comment", Type: "string", Required: true}}},
			{Name: "nagios.cancel_downtime", Title: "Cancel downtime", Support: provider.Supported, BaseRisk: "low", Idempotent: true, PlanExact: true,
				Description: "Deletes the downtimes with the given comment on a host or service so notifications resume.", Rollback: "schedule it again",
				Params: []provider.ParamSpec{{Name: "host", Type: "string", Required: true}, {Name: "service", Type: "string"}, {Name: "comment", Type: "string", Required: true}}},
			{Name: "nagios.set_host_notifications", Title: "Enable or disable host notifications", Support: provider.Supported, BaseRisk: "medium", Idempotent: true, PlanExact: true,
				Description: "Turns notifications for a host on or off; verified by reading the host status back.", Rollback: "set the previous value recorded in the plan",
				Undo:   provider.UndoBy("nagios.set_host_notifications", "host", "enabled=$fact:previous_enabled"),
				Params: []provider.ParamSpec{{Name: "host", Type: "string", Required: true}, {Name: "enabled", Type: "bool", Required: true}}},
		},
		Limitations: []string{"Configuration (hosts, services, commands, contacts) is read-only: Nagios Core reads it from files.",
			"Commands are processed asynchronously by Nagios; verification polls the status data for up to 90 seconds.",
			"Only fixed downtime that starts now; flexible and triggered downtime are discovered but not created.",
			"Needs the JSON CGIs (Nagios Core 4.x) and cmd.cgi with check_external_commands=1."},
		CatalogIDs: []string{"CAP-INT-041"},
	}
}

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := newClient(provider.Connection{Config: m})
	return err
}

type programStatus struct {
	Version           string `json:"version"`
	ProgramStart      int64  `json:"program_start"`
	EnableNotif       bool   `json:"enable_notifications"`
	ExecuteHostChecks bool   `json:"execute_host_checks"`
}

// Health reads the program status with the configured credentials.
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	c, err := newClient(cn)
	if err != nil {
		return err
	}
	var d struct {
		P programStatus `json:"programstatus"`
	}
	if err := c.status(ctx, url.Values{"query": {"programstatus"}}, &d); err != nil {
		return err
	}
	if !strings.HasPrefix(d.P.Version, "4.") {
		return provider.Permanent("unsupported Nagios Core version "+d.P.Version, nil)
	}
	return nil
}

type hostStatus struct {
	Name         string `json:"name"`
	Status       int    `json:"status"`
	Output       string `json:"plugin_output"`
	Notif        bool   `json:"notifications_enabled"`
	Downtime     int    `json:"scheduled_downtime_depth"`
	Acked        bool   `json:"problem_has_been_acknowledged"`
	LastCheck    int64  `json:"last_check"`
	ChecksEnable bool   `json:"checks_enabled"`
}

type serviceStatus struct {
	Host     string `json:"host_name"`
	Desc     string `json:"description"`
	Status   int    `json:"status"`
	Output   string `json:"plugin_output"`
	Notif    bool   `json:"notifications_enabled"`
	Downtime int    `json:"scheduled_downtime_depth"`
	Acked    bool   `json:"problem_has_been_acknowledged"`
}

type downtime struct {
	ID       int    `json:"downtime_id"`
	Type     int    `json:"type"` // 1 service, 2 host
	Host     string `json:"host_name"`
	Service  string `json:"service_description"`
	Start    int64  `json:"start_time"`
	End      int64  `json:"end_time"`
	Fixed    bool   `json:"fixed"`
	InEffect bool   `json:"is_in_effect"`
	Author   string `json:"author"`
	Comment  string `json:"comment"`
}

var hostStates = map[int]string{1: "pending", 2: "up", 4: "down", 8: "unreachable"}
var serviceStates = map[int]string{1: "pending", 2: "ok", 4: "warning", 8: "unknown", 16: "critical"}

func ms(v int64) time.Time { return time.UnixMilli(v).UTC() }

func (c *client) downtimes(ctx context.Context) ([]downtime, error) {
	var d struct {
		List map[string]downtime `json:"downtimelist"`
	}
	if err := c.status(ctx, url.Values{"query": {"downtimelist"}, "details": {"true"}}, &d); err != nil {
		return nil, err
	}
	out := make([]downtime, 0, len(d.List))
	for _, x := range d.List {
		out = append(out, x)
	}
	return out, nil
}

func (c *client) host(ctx context.Context, name string) (*hostStatus, error) {
	var d struct {
		H hostStatus `json:"host"`
	}
	if err := c.status(ctx, url.Values{"query": {"host"}, "hostname": {name}}, &d); err != nil {
		return nil, err
	}
	if d.H.Name == "" {
		return nil, provider.WithCode(provider.Business("host %s does not exist (or the user may not see it)", name), provider.CodeNotFound)
	}
	return &d.H, nil
}

func (c *client) service(ctx context.Context, host, desc string) (*serviceStatus, error) {
	var d struct {
		S serviceStatus `json:"service"`
	}
	if err := c.status(ctx, url.Values{"query": {"service"}, "hostname": {host}, "servicedescription": {desc}}, &d); err != nil {
		return nil, err
	}
	if d.S.Desc == "" {
		return nil, provider.WithCode(provider.Business("service %s on %s does not exist", desc, host), provider.CodeNotFound)
	}
	return &d.S, nil
}

func root(c *client) string {
	u, _ := url.Parse(c.base)
	return "nagios://" + u.Host
}

// Discover reads the program, hosts, services and downtimes.
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	c, err := newClient(cn)
	if err != nil {
		return nil, err
	}
	var prog struct {
		P programStatus `json:"programstatus"`
	}
	if err := c.status(ctx, url.Values{"query": {"programstatus"}}, &prog); err != nil {
		return nil, err
	}
	var hl struct {
		List map[string]hostStatus `json:"hostlist"`
	}
	if err := c.status(ctx, url.Values{"query": {"hostlist"}, "details": {"true"}}, &hl); err != nil {
		return nil, err
	}
	var sl struct {
		List map[string]map[string]serviceStatus `json:"servicelist"`
	}
	if err := c.status(ctx, url.Values{"query": {"servicelist"}, "details": {"true"}}, &sl); err != nil {
		return nil, err
	}
	dts, err := c.downtimes(ctx)
	if err != nil {
		return nil, err
	}
	r := root(c)
	o := &provider.Observation{ObservedAt: time.Now().UTC()}
	o.Entities = append(o.Entities, provider.EntityObservation{Type: "nagios.server", Name: strings.TrimPrefix(r, "nagios://"), ProviderRef: r,
		Attrs:         map[string]any{"version": prog.P.Version, "started": ms(prog.P.ProgramStart)},
		ObservedState: map[string]any{"notifications_enabled": prog.P.EnableNotif, "host_checks_enabled": prog.P.ExecuteHostChecks}})
	rel := func(src, dst, typ string) {
		o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: src, DstRef: dst, Type: typ, Method: provider.MethodObservedConfig, Confidence: 1})
	}
	for name, h := range hl.List {
		ref := r + "/host/" + url.PathEscape(name)
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "nagios.host", Name: name, ProviderRef: ref,
			Attrs: map[string]any{"output": h.Output},
			ObservedState: map[string]any{"state": hostStates[h.Status], "notifications_enabled": h.Notif, "in_downtime": h.Downtime > 0,
				"acknowledged": h.Acked, "checks_enabled": h.ChecksEnable}})
		rel(r, ref, "monitors")
	}
	for host, svcs := range sl.List {
		for desc, s := range svcs {
			ref := r + "/service/" + url.PathEscape(host) + "/" + url.PathEscape(desc)
			o.Entities = append(o.Entities, provider.EntityObservation{Type: "nagios.service", Name: host + "/" + desc, ProviderRef: ref,
				Attrs:         map[string]any{"host": host, "description": desc, "output": s.Output},
				ObservedState: map[string]any{"state": serviceStates[s.Status], "notifications_enabled": s.Notif, "in_downtime": s.Downtime > 0, "acknowledged": s.Acked}})
			rel(r+"/host/"+url.PathEscape(host), ref, "hosts")
		}
	}
	for _, d := range dts {
		ref := r + "/downtime/" + strconv.Itoa(d.ID)
		target := r + "/host/" + url.PathEscape(d.Host)
		if d.Type == 1 {
			target = r + "/service/" + url.PathEscape(d.Host) + "/" + url.PathEscape(d.Service)
		}
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "nagios.downtime", Name: d.Comment, ProviderRef: ref,
			Attrs:         map[string]any{"host": d.Host, "service": d.Service, "start": ms(d.Start), "end": ms(d.End), "fixed": d.Fixed, "author": d.Author},
			ObservedState: map[string]any{"in_effect": d.InEffect}})
		rel(ref, target, "suppresses")
	}
	return o, nil
}

type dtReq struct {
	host, service, comment string
	duration               time.Duration
}

func parseDowntime(r provider.ChangeRequest, needDuration bool) (dtReq, error) {
	d := dtReq{host: strings.TrimSpace(provider.StringParam(r.Params, "host")), service: strings.TrimSpace(provider.StringParam(r.Params, "service")),
		comment: strings.TrimSpace(provider.StringParam(r.Params, "comment")), duration: time.Duration(provider.IntParam(r.Params, "duration_minutes", 0)) * time.Minute}
	switch {
	case !nameRe.MatchString(d.host):
		return d, provider.Business("host must be a Nagios host name")
	case d.service != "" && !nameRe.MatchString(d.service):
		return d, provider.Business("service must be a service description")
	case d.comment == "" || len(d.comment) > 500 || strings.ContainsAny(d.comment, ";\n\r"):
		return d, provider.Business("a comment (no semicolons or line breaks) is required: it identifies the downtime")
	case needDuration && (d.duration < 5*time.Minute || d.duration > MaxDowntime):
		return d, provider.Business("duration_minutes must be between 5 and %d", int(MaxDowntime.Minutes()))
	}
	return d, nil
}

func (d dtReq) matches(x downtime) bool {
	if x.Host != d.host || x.Comment != d.comment {
		return false
	}
	if d.service == "" {
		return x.Type == 2
	}
	return x.Type == 1 && x.Service == d.service
}

func (d dtReq) ref(r string) string {
	if d.service == "" {
		return r + "/host/" + url.PathEscape(d.host)
	}
	return r + "/service/" + url.PathEscape(d.host) + "/" + url.PathEscape(d.service)
}

func (c *client) matching(ctx context.Context, d dtReq) ([]downtime, error) {
	all, err := c.downtimes(ctx)
	if err != nil {
		return nil, err
	}
	var out []downtime
	for _, x := range all {
		if d.matches(x) {
			out = append(out, x)
		}
	}
	return out, nil
}

// Plan reads current state.
func (p *Provider) Plan(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	c, err := newClient(cn)
	if err != nil {
		return nil, err
	}
	rt := root(c)
	switch r.Operation {
	case "nagios.schedule_downtime", "nagios.cancel_downtime":
		d, err := parseDowntime(r, r.Operation == "nagios.schedule_downtime")
		if err != nil {
			return nil, err
		}
		h, err := c.host(ctx, d.host)
		if err != nil {
			return nil, err
		}
		state := hostStates[h.Status]
		if d.service != "" {
			s, err := c.service(ctx, d.host, d.service)
			if err != nil {
				return nil, err
			}
			state = serviceStates[s.Status]
		}
		ex, err := c.matching(ctx, d)
		if err != nil {
			return nil, err
		}
		ref := d.ref(rt)
		if r.Operation == "nagios.cancel_downtime" {
			if len(ex) == 0 {
				return &provider.Plan{Exact: true, Noop: true, TargetRef: ref, Changes: []provider.PlannedChange{{Action: "noop", Type: "nagios.downtime", ProviderRef: ref, Detail: "no downtime with this comment"}}}, nil
			}
			idList := []int{}
			for _, x := range ex {
				idList = append(idList, x.ID)
			}
			return &provider.Plan{Exact: true, TargetRef: ref, Facts: map[string]any{"downtime_ids": idList},
				Statements: []string{fmt.Sprintf("DEL_%s_DOWNTIME %v", map[bool]string{true: "HOST", false: "SVC"}[d.service == ""], idList)},
				Changes:    []provider.PlannedChange{{Action: "delete", Type: "nagios.downtime", ProviderRef: ref, Detail: fmt.Sprintf("%d downtime(s)", len(ex))}}}, nil
		}
		for _, x := range ex {
			if x.End > time.Now().UnixMilli() {
				return &provider.Plan{Exact: true, Noop: true, TargetRef: ref, Facts: map[string]any{"downtime_id": x.ID, "until": ms(x.End)},
					Changes: []provider.PlannedChange{{Action: "noop", Type: "nagios.downtime", ProviderRef: ref, Detail: "an active downtime with this comment exists"}}}, nil
			}
		}
		pl := &provider.Plan{Exact: true, TargetRef: ref, Facts: map[string]any{"current_state": state, "duration": d.duration.String()},
			Statements: []string{fmt.Sprintf("SCHEDULE_%s_DOWNTIME %s %s for %s", map[bool]string{true: "HOST", false: "SVC"}[d.service == ""], d.host, d.service, d.duration)},
			Changes:    []provider.PlannedChange{{Action: "create", Type: "nagios.downtime", ProviderRef: ref, Detail: fmt.Sprintf("fixed downtime for %s", d.duration)}},
			Warnings:   []string{"Nagios sends no notifications for this target while the downtime is in effect"}}
		if state != "up" && state != "ok" {
			pl.Warnings = append(pl.Warnings, "the target is "+state+" now; the downtime would hide that")
		}
		return pl, nil
	case "nagios.set_host_notifications":
		host := strings.TrimSpace(provider.StringParam(r.Params, "host"))
		if !nameRe.MatchString(host) {
			return nil, provider.Business("host must be a Nagios host name")
		}
		h, err := c.host(ctx, host)
		if err != nil {
			return nil, err
		}
		want := provider.BoolParam(r.Params, "enabled", true)
		ref := rt + "/host/" + url.PathEscape(host)
		pl := &provider.Plan{Exact: true, TargetRef: ref, Facts: map[string]any{"previous_enabled": h.Notif}}
		if h.Notif == want {
			pl.Noop = true
			pl.Changes = []provider.PlannedChange{{Action: "noop", Type: "nagios.host", ProviderRef: ref, Detail: "already as requested"}}
			return pl, nil
		}
		pl.Statements = []string{map[bool]string{true: "ENABLE", false: "DISABLE"}[want] + "_HOST_NOTIFICATIONS " + host}
		pl.Changes = []provider.PlannedChange{{Action: "update", Type: "nagios.host", ProviderRef: ref, Detail: fmt.Sprintf("notifications %v -> %v", h.Notif, want)}}
		if !want {
			pl.Warnings = append(pl.Warnings, "nobody is notified about this host until notifications are enabled again")
		}
		return pl, nil
	}
	return nil, provider.Business("unknown operation %q", r.Operation)
}

// Nagios command numbers (include/common.h).
const (
	cmdEnableHostNotifications  = 24
	cmdDisableHostNotifications = 25
	cmdScheduleSvcDowntime      = 56
	cmdScheduleHostDowntime     = 55
	cmdDelHostDowntime          = 78
	cmdDelSvcDowntime           = 79
)

// Apply submits the command.
func (p *Provider) Apply(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	pl, err := p.Plan(ctx, cn, r)
	if err != nil {
		return nil, err
	}
	if pl.Noop {
		return &provider.ApplyResult{Applied: false, Output: []string{pl.Changes[0].Detail}}, nil
	}
	c, _ := newClient(cn)
	switch r.Operation {
	case "nagios.schedule_downtime":
		d, _ := parseDowntime(r, true)
		now := time.Now()
		f := url.Values{"host": {d.host}, "com_data": {d.comment}, "trigger": {"0"}, "fixed": {"1"}, "start_time": {c.when(now)},
			"end_time": {c.when(now.Add(d.duration))}, "hours": {strconv.Itoa(int(d.duration.Hours()))}, "minutes": {strconv.Itoa(int(d.duration.Minutes()) % 60)}}
		typ := cmdScheduleHostDowntime
		if d.service != "" {
			typ = cmdScheduleSvcDowntime
			f.Set("service", d.service)
		}
		if err := c.command(ctx, typ, f); err != nil {
			return nil, err
		}
		return &provider.ApplyResult{Applied: true, Output: []string{"downtime submitted until " + now.Add(d.duration).UTC().Format(time.RFC3339)}}, nil
	case "nagios.cancel_downtime":
		d, _ := parseDowntime(r, false)
		typ := cmdDelHostDowntime
		if d.service != "" {
			typ = cmdDelSvcDowntime
		}
		for _, id := range pl.Facts["downtime_ids"].([]int) {
			if err := c.command(ctx, typ, url.Values{"down_id": {strconv.Itoa(id)}}); err != nil {
				return nil, err
			}
		}
		return &provider.ApplyResult{Applied: true, Output: []string{pl.Changes[0].Detail + " cancelled"}}, nil
	case "nagios.set_host_notifications":
		typ := cmdDisableHostNotifications
		if provider.BoolParam(r.Params, "enabled", true) {
			typ = cmdEnableHostNotifications
		}
		if err := c.command(ctx, typ, url.Values{"host": {strings.TrimSpace(provider.StringParam(r.Params, "host"))}}); err != nil {
			return nil, err
		}
		return &provider.ApplyResult{Applied: true, Output: []string{pl.Changes[0].Detail}}, nil
	}
	return nil, provider.Business("unknown operation %q", r.Operation)
}

// Verify polls the status data until Nagios has processed the command.
func (p *Provider) Verify(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	c, err := newClient(cn)
	if err != nil {
		return nil, err
	}
	check := func() ([]provider.Check, error) {
		switch r.Operation {
		case "nagios.schedule_downtime":
			d, err := parseDowntime(r, true)
			if err != nil {
				return nil, err
			}
			ex, err := c.matching(ctx, d)
			if err != nil {
				return nil, err
			}
			for _, x := range ex {
				if x.End > time.Now().UnixMilli() {
					return []provider.Check{{Name: "downtime scheduled", Passed: true, Detail: fmt.Sprintf("id %d until %s", x.ID, ms(x.End).Format(time.RFC3339))},
						{Name: "in effect now", Passed: x.InEffect}}, nil
				}
			}
			return []provider.Check{{Name: "downtime scheduled", Passed: false}}, nil
		case "nagios.cancel_downtime":
			d, err := parseDowntime(r, false)
			if err != nil {
				return nil, err
			}
			ex, err := c.matching(ctx, d)
			if err != nil {
				return nil, err
			}
			return []provider.Check{{Name: "downtime gone", Passed: len(ex) == 0, Detail: fmt.Sprintf("%d left", len(ex))}}, nil
		case "nagios.set_host_notifications":
			h, err := c.host(ctx, strings.TrimSpace(provider.StringParam(r.Params, "host")))
			if err != nil {
				return nil, err
			}
			want := provider.BoolParam(r.Params, "enabled", true)
			return []provider.Check{{Name: "host notifications read back", Passed: h.Notif == want, Detail: fmt.Sprintf("enabled=%v", h.Notif)}}, nil
		}
		return nil, provider.Business("unknown operation %q", r.Operation)
	}
	deadline := time.Now().Add(p.PollFor)
	for {
		checks, err := check()
		if err != nil {
			return nil, err
		}
		ok := true
		for _, ch := range checks {
			ok = ok && ch.Passed
		}
		if ok {
			return &provider.VerifyResult{Outcome: provider.Verified, Checks: checks}, nil
		}
		if time.Now().After(deadline) {
			return &provider.VerifyResult{Outcome: provider.VerifyFailed, Checks: append(checks, provider.Check{Name: "processed by Nagios within " + p.PollFor.String(), Passed: false})}, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(p.PollEvery):
		}
	}
}
