// Package ansible is the first-party Ansible provider. A connection is an inventory of SSH hosts
// with pinned host keys and a private key; a change runs a playbook against them.
//
// Plans are Ansible check mode with diffs (--check --diff), so they list per host and task what
// would change. Apply runs the playbook for real; verification runs check mode again and passes
// only when nothing would change any more (the hosts converged). Playbooks are inline YAML and
// are refused when they would run anything on the worker itself: delegate_to, local_action,
// connection overrides, lookups, controller-side files (src, script, fetch) and includes.
package ansible

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/aetherion/aetherion/pkg/provider"
)

// Name is the provider identifier.
const Name = "ansible"

// Provider implements provider.Provider by running ansible-playbook on the worker.
type Provider struct {
	Playbook string // ansible-playbook binary
	Adhoc    string // ansible binary
	Timeout  time.Duration
}

// New returns a provider using AETHER_ANSIBLE_BIN_DIR (default: PATH).
func New() *Provider {
	dir := os.Getenv("AETHER_ANSIBLE_BIN_DIR")
	p := &Provider{Playbook: "ansible-playbook", Adhoc: "ansible", Timeout: 30 * time.Minute}
	if dir != "" {
		p.Playbook, p.Adhoc = filepath.Join(dir, "ansible-playbook"), filepath.Join(dir, "ansible")
	}
	return p
}

var (
	hostRe = regexp.MustCompile(`^[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?$`)
	userRe = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	varRe  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
)

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	return provider.Capabilities{
		Name: Name, DisplayName: "Ansible", Category: "configuration", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"ansible-core 2.17 against Ubuntu 24.04 over OpenSSH"}, Discover: provider.Supported,
		Config: []provider.ParamSpec{
			{Name: "hosts", Type: "string_list", Required: true, Description: "host or host:port"},
			{Name: "user", Type: "string", Required: true},
			{Name: "known_hosts", Type: "string", Required: true, Description: "known_hosts lines pinning every host key"},
			{Name: "become", Type: "bool", Default: false, Description: "Run tasks with sudo"},
		},
		SecretHint: "The SSH private key (OpenSSH PEM).",
		Operations: []provider.OperationSpec{
			{Name: "ansible.run_playbook", Title: "Run a playbook", Support: provider.Supported, BaseRisk: "high", PlanExact: false,
				Description: "Runs an inline playbook against the connection's hosts. The plan is check mode with diffs (per host and task); apply runs it; verification runs check mode again and passes when nothing would change.",
				Rollback:    "run a playbook that restores the previous state; Ansible has no automatic undo",
				Params: []provider.ParamSpec{{Name: "playbook", Type: "string", Required: true, Description: "Playbook YAML"},
					{Name: "extra_vars", Type: "object"}, {Name: "limit", Type: "string_list", Description: "Subset of hosts"}}},
		},
		Limitations: []string{"Inline playbooks only; roles, includes, lookups, delegate_to/local_action and controller-side files are refused so nothing runs on the worker.",
			"Check mode is approximate for modules without check-mode support; such tasks are reported and the plan is marked approximate.",
			"Hosts need Python 3 for most modules.", "No Windows (WinRM) hosts."},
		CatalogIDs: []string{"CAP-INT-016"},
	}
}

type config struct {
	hosts      []string
	user       string
	knownHosts string
	become     bool
}

func parseConfig(m map[string]any) (config, error) {
	c := config{hosts: provider.StringListParam(m, "hosts"), user: provider.StringParam(m, "user"), knownHosts: provider.StringParam(m, "known_hosts"),
		become: provider.BoolParam(m, "become", false)}
	if len(c.hosts) == 0 || len(c.hosts) > 500 {
		return c, provider.Business("hosts must list 1 to 500 hosts")
	}
	for _, h := range c.hosts {
		if !hostRe.MatchString(h) {
			return c, provider.Business("host %q is not host or host:port", h)
		}
	}
	if !userRe.MatchString(c.user) {
		return c, provider.Business("user is not a valid user name")
	}
	if strings.TrimSpace(c.knownHosts) == "" {
		return c, provider.Business("known_hosts is required: host keys are pinned, never accepted on first use")
	}
	return c, nil
}

// ValidateConfig checks configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := parseConfig(m)
	return err
}

// forbidden keys anywhere in a playbook.
var forbiddenKeys = map[string]string{
	"delegate_to": "runs a task elsewhere, possibly on the worker", "local_action": "runs on the worker", "connection": "changes how hosts are reached",
	"vars_files": "reads files on the worker", "include_tasks": "includes files from the worker", "import_tasks": "includes files from the worker",
	"import_playbook": "includes files from the worker", "include_role": "roles are not supported", "import_role": "roles are not supported",
	"roles": "roles are not supported", "include_vars": "reads files on the worker", "include": "includes files from the worker",
	"ansible_connection": "changes how hosts are reached", "ansible_python_interpreter": "interpreters are chosen automatically",
	"script": "runs a script from the worker", "ansible.builtin.script": "runs a script from the worker",
	"fetch": "writes files on the worker", "ansible.builtin.fetch": "writes files on the worker", "synchronize": "runs rsync from the worker",
	"ansible.posix.synchronize": "runs rsync from the worker", "add_host": "changes the inventory", "ansible.builtin.add_host": "changes the inventory",
}

var (
	freeSrcRe   = regexp.MustCompile(`(^|\s)src=`)
	remoteSrcRe = regexp.MustCompile(`(^|\s)remote_src=(true|yes|True|1)\b`)
)

//go:embed plugin/aetherion_json.py
var callbackPlugin string

var lookupRe = regexp.MustCompile(`\b(lookup|query|q)\s*\(|pipe\b|ansible_env|hostvars\[['"]localhost`)

// checkPlaybook parses the playbook and refuses anything that would act on the worker.
func checkPlaybook(src string, inventory map[string]bool) ([]map[string]any, error) {
	if len(src) == 0 || len(src) > 256<<10 {
		return nil, provider.Business("playbook must be 1 byte to 256 KiB of YAML")
	}
	var plays []map[string]any
	if err := yaml.Unmarshal([]byte(src), &plays); err != nil || len(plays) == 0 {
		return nil, provider.Business("playbook must be a YAML list of plays")
	}
	for i, play := range plays {
		hosts, _ := play["hosts"].(string)
		if hosts == "" {
			return nil, provider.Business("play %d needs hosts", i+1)
		}
		for _, h := range strings.Split(hosts, ":") {
			h = strings.TrimSpace(h)
			if h != "all" && !inventory[h] {
				return nil, provider.Business("play %d targets %q, which is not one of the connection's hosts", i+1, h)
			}
		}
		if err := walk(play, fmt.Sprintf("play %d", i+1)); err != nil {
			return nil, err
		}
	}
	return plays, nil
}

func walk(v any, where string) error {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			if why, bad := forbiddenKeys[k]; bad {
				return provider.Business("%s: %q is not allowed (%s)", where, k, why)
			}
			if k == "src" || k == "remote_src" && val != true {
				if k == "src" {
					if m, ok := x["remote_src"].(bool); !ok || !m {
						return provider.Business("%s: \"src\" reads files on the worker; use content or remote_src: true", where)
					}
				}
			}
			if strings.HasPrefix(k, "ansible_") && k != "ansible_become" && k != "ansible_check_mode" {
				return provider.Business("%s: connection variable %q is not allowed", where, k)
			}
			if err := walk(val, where); err != nil {
				return err
			}
		}
	case []any:
		for _, e := range x {
			if err := walk(e, where); err != nil {
				return err
			}
		}
	case string:
		if freeSrcRe.MatchString(x) && !remoteSrcRe.MatchString(x) {
			return provider.Business("%s: \"src=\" reads files on the worker; use content or remote_src=true", where)
		}
		if lookupRe.MatchString(x) {
			return provider.Business("%s: lookups and controller expressions are not allowed (%q)", where, truncate(x, 80))
		}
	}
	return nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return strings.ToValidUTF8(s[:n], "") + "…"
	}
	return s
}

type workspace struct {
	dir string
	env []string
	key string
}

func (p *Provider) open(cn provider.Connection, cfg config) (*workspace, error) {
	if _, err := exec.LookPath(p.Playbook); err != nil {
		return nil, provider.WithCode(provider.Permanent("ansible-playbook is not installed on this worker (AETHER_ANSIBLE_BIN_DIR)", err), provider.CodeUnavailable)
	}
	if !strings.Contains(cn.Secret, "PRIVATE KEY") {
		return nil, provider.WithCode(provider.Permanent("the secret must be an SSH private key", nil), provider.CodeAuth)
	}
	dir, err := os.MkdirTemp("", "aetherion-ansible-")
	if err != nil {
		return nil, provider.Transient("cannot create workspace", err)
	}
	w := &workspace{dir: dir, key: cn.Secret}
	inv := strings.Builder{}
	inv.WriteString("[all]\n")
	for _, h := range cfg.hosts {
		host, port := h, "22"
		if hh, pp, err := net.SplitHostPort(h); err == nil {
			host, port = hh, pp
		}
		fmt.Fprintf(&inv, "%s ansible_host=%s ansible_port=%s\n", h, host, port)
	}
	fmt.Fprintf(&inv, "[all:vars]\nansible_user=%s\nansible_ssh_private_key_file=%s/key\nansible_become=%t\n", cfg.user, dir, cfg.become)
	files := map[string]string{
		"key": strings.TrimSpace(cn.Secret) + "\n", "known_hosts": cfg.knownHosts + "\n", "inventory.ini": inv.String(),
		"ansible.cfg": fmt.Sprintf(`[defaults]
inventory = %[1]s/inventory.ini
host_key_checking = True
retry_files_enabled = False
stdout_callback = aetherion_json
callback_plugins = %[1]s/callback_plugins
callbacks_enabled =
interpreter_python = auto_silent
forks = 10
timeout = 30
local_tmp = %[1]s/tmp
gathering = explicit
deprecation_warnings = False
[ssh_connection]
ssh_args = -o UserKnownHostsFile=%[1]s/known_hosts -o StrictHostKeyChecking=yes -o IdentitiesOnly=yes -o ControlMaster=no -o PasswordAuthentication=no
`, dir),
	}
	if err := os.MkdirAll(filepath.Join(dir, "callback_plugins"), 0o700); err != nil {
		os.RemoveAll(dir)
		return nil, provider.Transient("cannot create workspace", err)
	}
	files["callback_plugins/aetherion_json.py"] = callbackPlugin
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			os.RemoveAll(dir)
			return nil, provider.Transient("cannot write workspace", err)
		}
	}
	w.env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "ANSIBLE_CONFIG=" + dir + "/ansible.cfg", "ANSIBLE_NOCOLOR=1", "ANSIBLE_LOAD_CALLBACK_PLUGINS=1", "LANG=C.UTF-8"}
	return w, nil
}

func (w *workspace) close() { _ = os.RemoveAll(w.dir) }

func (w *workspace) redact(s string) string {
	return strings.ReplaceAll(s, strings.TrimSpace(w.key), "[REDACTED]")
}

// result is the json callback's document.
type result struct {
	Plays []struct {
		Play struct {
			Name string `json:"name"`
		} `json:"play"`
		Tasks []struct {
			Task struct {
				Name string `json:"name"`
			} `json:"task"`
			Hosts map[string]struct {
				Changed     bool   `json:"changed"`
				Failed      bool   `json:"failed"`
				Skipped     bool   `json:"skipped"`
				Unreachable bool   `json:"unreachable"`
				Msg         any    `json:"msg"`
				SkipReason  string `json:"skip_reason"`
				Diff        any    `json:"diff"`
			} `json:"hosts"`
		} `json:"tasks"`
	} `json:"plays"`
	Stats map[string]struct {
		Changed     int `json:"changed"`
		Failures    int `json:"failures"`
		Unreachable int `json:"unreachable"`
		Ok          int `json:"ok"`
		Skipped     int `json:"skipped"`
	} `json:"stats"`
}

func (p *Provider) run(ctx context.Context, w *workspace, r provider.ChangeRequest, check bool) (*result, error) {
	cfg := r.Params
	if err := os.WriteFile(filepath.Join(w.dir, "playbook.yml"), []byte(provider.StringParam(cfg, "playbook")), 0o600); err != nil {
		return nil, provider.Transient("cannot write playbook", err)
	}
	args := []string{filepath.Join(w.dir, "playbook.yml")}
	if check {
		args = append(args, "--check", "--diff")
	}
	if ev, ok := cfg["extra_vars"].(map[string]any); ok && len(ev) > 0 {
		for k := range ev {
			if !varRe.MatchString(k) || strings.HasPrefix(k, "ansible_") {
				return nil, provider.Business("extra var %q is not allowed", k)
			}
		}
		if err := walk(ev, "extra_vars"); err != nil {
			return nil, err
		}
		b, _ := json.Marshal(ev)
		args = append(args, "--extra-vars", string(b))
	}
	if lim := provider.StringListParam(cfg, "limit"); len(lim) > 0 {
		args = append(args, "--limit", strings.Join(lim, ","))
	}
	ctx, cancel := context.WithTimeout(ctx, p.Timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, p.Playbook, args...)
	cmd.Dir, cmd.Env = w.dir, w.env
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	var res result
	if jerr := json.Unmarshal(out.Bytes(), &res); jerr != nil || res.Stats == nil {
		msg := w.redact(strings.TrimSpace(errb.String() + "\n" + out.String()))
		if len(msg) > 2000 {
			msg = msg[len(msg)-2000:]
		}
		if err != nil {
			return nil, provider.Business("ansible-playbook failed: %s", msg)
		}
		return nil, provider.Transient("unreadable ansible output: "+truncate(msg, 300), jerr)
	}
	return &res, nil
}

func (res *result) failures() []string {
	var out []string
	hosts := make([]string, 0, len(res.Stats))
	for h := range res.Stats {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	for _, h := range hosts {
		s := res.Stats[h]
		if s.Unreachable > 0 {
			out = append(out, h+": unreachable")
		}
		if s.Failures > 0 {
			out = append(out, fmt.Sprintf("%s: %d failed task(s)", h, s.Failures))
		}
	}
	for _, pl := range res.Plays {
		for _, t := range pl.Tasks {
			for h, r := range t.Hosts {
				if r.Failed || r.Unreachable {
					out = append(out, fmt.Sprintf("%s / %s: %v", h, t.Task.Name, truncate(fmt.Sprint(r.Msg), 200)))
				}
			}
		}
	}
	return out
}

func hostSet(cfg config) map[string]bool {
	m := map[string]bool{}
	for _, h := range cfg.hosts {
		m[h] = true
	}
	return m
}

// Health connects to every host with the ping module.
func (p *Provider) Health(ctx context.Context, cn provider.Connection) error {
	_, err := p.facts(ctx, cn, "ping")
	return err
}

func (p *Provider) facts(ctx context.Context, cn provider.Connection, module string) (map[string]map[string]any, error) {
	cfg, err := parseConfig(cn.Config)
	if err != nil {
		return nil, err
	}
	w, err := p.open(cn, cfg)
	if err != nil {
		return nil, err
	}
	defer w.close()
	args := []string{"all", "-m", module}
	if module == "setup" {
		args = append(args, "-a", "gather_subset=!all,!min,hardware,distribution,kernel,network")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, p.Adhoc, args...)
	cmd.Dir, cmd.Env = w.dir, append(w.env, "ANSIBLE_STDOUT_CALLBACK=aetherion_json")
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	_ = cmd.Run()
	var res struct {
		Plays []struct {
			Tasks []struct {
				Hosts map[string]map[string]any `json:"hosts"`
			} `json:"tasks"`
		} `json:"plays"`
	}
	if err := json.Unmarshal(out.Bytes(), &res); err != nil || len(res.Plays) == 0 || len(res.Plays[0].Tasks) == 0 {
		return nil, provider.WithCode(provider.Transient("ansible did not answer: "+truncate(w.redact(errb.String()), 300), err), provider.CodeUnavailable)
	}
	hosts := res.Plays[0].Tasks[0].Hosts
	for h, r := range hosts {
		if r["unreachable"] == true || r["failed"] == true {
			msg := truncate(w.redact(fmt.Sprint(r["msg"])), 300)
			if strings.Contains(msg, "Host key verification failed") || strings.Contains(msg, "REMOTE HOST IDENTIFICATION HAS CHANGED") {
				return nil, provider.WithCode(provider.Permanent(h+": host key does not match known_hosts", nil), provider.CodeAuth)
			}
			if strings.Contains(msg, "Permission denied") {
				return nil, provider.WithCode(provider.Permanent(h+": the key was refused", nil), provider.CodeAuth)
			}
			return nil, provider.WithCode(provider.Transient(h+": "+msg, nil), provider.CodeUnavailable)
		}
	}
	return hosts, nil
}

// Discover gathers facts from every host.
func (p *Provider) Discover(ctx context.Context, cn provider.Connection) (*provider.Observation, error) {
	hosts, err := p.facts(ctx, cn, "setup")
	if err != nil {
		return nil, err
	}
	o := &provider.Observation{ObservedAt: time.Now().UTC()}
	names := make([]string, 0, len(hosts))
	for h := range hosts {
		names = append(names, h)
	}
	sort.Strings(names)
	for _, h := range names {
		f, _ := hosts[h]["ansible_facts"].(map[string]any)
		attrs := map[string]any{}
		for _, k := range []string{"ansible_distribution", "ansible_distribution_version", "ansible_kernel", "ansible_architecture", "ansible_processor_vcpus", "ansible_memtotal_mb", "ansible_hostname", "ansible_default_ipv4"} {
			if v, ok := f[k]; ok {
				attrs[strings.TrimPrefix(k, "ansible_")] = v
			}
		}
		o.Entities = append(o.Entities, provider.EntityObservation{Type: "ansible.host", Name: h, ProviderRef: "ansible://" + h, Attrs: attrs,
			ObservedState: map[string]any{"reachable": true}})
	}
	return o, nil
}

func (p *Provider) prepare(cn provider.Connection, r provider.ChangeRequest) (config, *workspace, error) {
	if r.Operation != "ansible.run_playbook" {
		return config{}, nil, provider.Business("unknown operation %q", r.Operation)
	}
	cfg, err := parseConfig(cn.Config)
	if err != nil {
		return cfg, nil, err
	}
	hs := hostSet(cfg)
	if _, err := checkPlaybook(provider.StringParam(r.Params, "playbook"), hs); err != nil {
		return cfg, nil, err
	}
	for _, h := range provider.StringListParam(r.Params, "limit") {
		if !hs[h] {
			return cfg, nil, provider.Business("limit names %q, which is not one of the connection's hosts", h)
		}
	}
	w, err := p.open(cn, cfg)
	return cfg, w, err
}

// Plan runs the playbook in check mode with diffs.
func (p *Provider) Plan(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	_, w, err := p.prepare(cn, r)
	if err != nil {
		return nil, err
	}
	defer w.close()
	res, err := p.run(ctx, w, r, true)
	if err != nil {
		return nil, err
	}
	if f := res.failures(); len(f) > 0 {
		return nil, provider.Business("check mode failed: %s", strings.Join(f, "; "))
	}
	pl := &provider.Plan{Exact: true, TargetRef: "ansible:" + strings.Join(provider.StringListParam(cn.Config, "hosts"), ","), Facts: map[string]any{}}
	var approx []string
	for _, play := range res.Plays {
		for _, t := range play.Tasks {
			hosts := make([]string, 0, len(t.Hosts))
			for h := range t.Hosts {
				hosts = append(hosts, h)
			}
			sort.Strings(hosts)
			for _, h := range hosts {
				hr := t.Hosts[h]
				if hr.Skipped && strings.Contains(strings.ToLower(hr.SkipReason+fmt.Sprint(hr.Msg)), "check mode") {
					approx = append(approx, h+" / "+t.Task.Name)
				}
				if hr.Changed {
					pl.Changes = append(pl.Changes, provider.PlannedChange{Action: "update", Type: "ansible.task", ProviderRef: "ansible://" + h + "/" + t.Task.Name,
						Detail: truncate(diffText(hr.Diff), 500)})
				}
			}
		}
	}
	stats := map[string]any{}
	for h, s := range res.Stats {
		stats[h] = map[string]int{"would_change": s.Changed, "ok": s.Ok, "skipped": s.Skipped}
	}
	pl.Facts["hosts"] = stats
	if len(approx) > 0 {
		pl.Exact = false
		pl.Warnings = append(pl.Warnings, "tasks without check-mode support were not evaluated: "+strings.Join(approx, ", "))
	}
	if len(pl.Changes) == 0 {
		pl.Noop = true
		pl.Changes = []provider.PlannedChange{{Action: "noop", Type: "ansible.play", ProviderRef: pl.TargetRef}}
	}
	return pl, nil
}

func diffText(d any) string {
	var parts []string
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case []any:
			for _, e := range x {
				walk(e)
			}
		case map[string]any:
			if b, ok := x["before"]; ok {
				parts = append(parts, fmt.Sprintf("%v -> %v", truncate(fmt.Sprint(b), 120), truncate(fmt.Sprint(x["after"]), 120)))
			} else if p, ok := x["prepared"].(string); ok {
				parts = append(parts, p)
			}
		}
	}
	walk(d)
	return strings.Join(parts, "; ")
}

// Apply runs the playbook.
func (p *Provider) Apply(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	_, w, err := p.prepare(cn, r)
	if err != nil {
		return nil, err
	}
	defer w.close()
	res, err := p.run(ctx, w, r, false)
	if err != nil {
		return nil, err
	}
	if f := res.failures(); len(f) > 0 {
		return nil, provider.Business("playbook failed: %s", strings.Join(f, "; "))
	}
	var out []string
	changed := 0
	hosts := make([]string, 0, len(res.Stats))
	for h := range res.Stats {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	for _, h := range hosts {
		s := res.Stats[h]
		changed += s.Changed
		out = append(out, h+": ok="+strconv.Itoa(s.Ok)+" changed="+strconv.Itoa(s.Changed)+" skipped="+strconv.Itoa(s.Skipped))
	}
	return &provider.ApplyResult{Applied: changed > 0, Output: out}, nil
}

// Verify runs check mode again: the hosts converged when nothing would change.
func (p *Provider) Verify(ctx context.Context, cn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	pl, err := p.Plan(ctx, cn, r)
	if err != nil {
		var pe *provider.Error
		if errors.As(err, &pe) && pe.Class == provider.ClassBusiness {
			return &provider.VerifyResult{Outcome: provider.VerifyFailed, Checks: []provider.Check{{Name: "check mode runs cleanly", Passed: false, Detail: err.Error()}}}, nil
		}
		return nil, err
	}
	var pending []string
	if !pl.Noop {
		for _, c := range pl.Changes {
			pending = append(pending, strings.TrimPrefix(c.ProviderRef, "ansible://"))
		}
	}
	checks := []provider.Check{{Name: "hosts converged: check mode reports no further changes", Passed: len(pending) == 0, Detail: strings.Join(pending, ", ")}}
	out := provider.Verified
	if len(pending) > 0 {
		out = provider.VerifyFailed
	} else if !pl.Exact {
		out = provider.Inconclusive
		checks = append(checks, provider.Check{Name: "every task supports check mode", Passed: false, Detail: strings.Join(pl.Warnings, "; ")})
	}
	return &provider.VerifyResult{Outcome: out, Checks: checks}, nil
}
