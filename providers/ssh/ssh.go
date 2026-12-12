// Package ssh is the first-party SSH provider for Linux hosts (bare metal or virtual
// machines). It discovers host facts over SSH with a pinned host key and changes hosts only
// through narrow operations: writing a file under an allowed path (with a backup and checksum
// verification), restoring that backup, and running commands from an explicit allowlist.
package ssh

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/aetherion/aetherion/pkg/provider/netguard"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	xssh "golang.org/x/crypto/ssh"

	"github.com/aetherion/aetherion/pkg/provider"
)

// Name is the provider identifier.
const Name = "ssh"

// MaxFileBytes bounds a written file.
const MaxFileBytes = 256 << 10

// BackupSuffix names the backup AETHERION keeps next to a file it replaces.
const BackupSuffix = ".aetherion.bak"

// Provider implements provider.Provider for SSH hosts.
type Provider struct{}

// New returns a provider.
func New() *Provider { return &Provider{} }

var pathRe = regexp.MustCompile(`^/[A-Za-z0-9._/-]{1,1000}$`)

type config struct {
	addr     string
	user     string
	hostKey  xssh.PublicKey
	allowed  []string // path prefixes for file operations
	commands []string // exact commands that may be run
}

func parseConfig(m map[string]any) (config, error) {
	c := config{user: provider.StringParam(m, "user"), allowed: provider.StringListParam(m, "allowed_paths"), commands: provider.StringListParam(m, "allowed_commands")}
	h := provider.StringParam(m, "host")
	port := provider.IntParam(m, "port", 22)
	var errs []error
	if h == "" || strings.ContainsAny(h, "/?#@ ") {
		errs = append(errs, errors.New("host is required"))
	}
	if port <= 0 || port > 65535 {
		errs = append(errs, errors.New("port must be 1-65535"))
	}
	c.addr = net.JoinHostPort(h, strconv.Itoa(port))
	if c.user == "" || strings.ContainsAny(c.user, " /@:") {
		errs = append(errs, errors.New("user is required"))
	}
	hk := strings.TrimSpace(provider.StringParam(m, "host_key"))
	if hk == "" {
		errs = append(errs, errors.New("host_key is required: AETHERION never trusts an unknown host key (give the server's public host key, e.g. the line from ssh-keyscan)"))
	} else {
		fields := strings.Fields(hk)
		if len(fields) >= 3 && !strings.HasPrefix(fields[0], "ssh-") && !strings.HasPrefix(fields[0], "ecdsa-") {
			hk = strings.Join(fields[1:], " ") // known_hosts line: drop the host column
		}
		k, _, _, _, err := xssh.ParseAuthorizedKey([]byte(hk))
		if err != nil {
			errs = append(errs, fmt.Errorf("host_key is not a public key: %v", err))
		}
		c.hostKey = k
	}
	for _, p := range c.allowed {
		if !pathRe.MatchString(p) || strings.Contains(p, "..") || p == "/" {
			errs = append(errs, fmt.Errorf("allowed path %q must be an absolute directory other than /", p))
		}
	}
	for _, cmd := range c.commands {
		if strings.TrimSpace(cmd) == "" || len(cmd) > 500 || strings.ContainsAny(cmd, "\n\r") {
			errs = append(errs, fmt.Errorf("allowed command %q is not a single line", cmd))
		}
	}
	return c, errors.Join(errs...)
}

func (c config) pathAllowed(p string) bool {
	if !pathRe.MatchString(p) || strings.Contains(p, "..") || strings.Contains(p, "//") || strings.HasSuffix(p, BackupSuffix) {
		return false
	}
	for _, a := range c.allowed {
		a = strings.TrimSuffix(a, "/")
		if strings.HasPrefix(p, a+"/") {
			return true
		}
	}
	return false
}

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	pathParam := provider.ParamSpec{Name: "path", Type: "string", Required: true, Description: "Absolute path under one of the connection's allowed_paths"}
	return provider.Capabilities{
		Name: Name, DisplayName: "Linux host (SSH)", Category: "compute", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"OpenSSH 9 on Alpine Linux"},
		Discover:       provider.Supported,
		Config: []provider.ParamSpec{
			{Name: "host", Type: "string", Required: true}, {Name: "port", Type: "int", Default: 22},
			{Name: "user", Type: "string", Required: true},
			{Name: "host_key", Type: "string", Required: true, Description: "The server's public host key (authorized_keys or known_hosts format); connections to any other key are refused"},
			{Name: "allowed_paths", Type: "string_list", Description: "Directories files may be written in (none = no file changes)"},
			{Name: "allowed_commands", Type: "string_list", Description: "Exact commands that may be run (none = no commands)"},
		},
		SecretHint: "An OpenSSH private key (PEM), stored as a secret reference. Password authentication is not supported.",
		Operations: []provider.OperationSpec{
			{Name: "ssh.write_file", Title: "Write file", Support: provider.Supported, BaseRisk: "medium",
				Description: "Writes a file atomically (temporary file, then rename) with a mode, after copying the previous version to <path>" + BackupSuffix + ". Verification compares the SHA-256 and mode read back from the host.",
				Idempotent:  true, PlanExact: true, Rollback: "ssh.restore_backup puts the previous version back",
				Params: []provider.ParamSpec{pathParam, {Name: "content", Type: "string", Required: true, Description: "File content (at most 256 KiB, UTF-8 text)"},
					{Name: "mode", Type: "string", Default: "0644", Description: "Octal file mode"}},
				Limitations: []string{"text files only", "owner and group are the SSH user's", "content is stored in the change record: never put secrets in it"}},
			{Name: "ssh.restore_backup", Title: "Restore file backup", Support: provider.Supported, BaseRisk: "medium",
				Description: "Moves <path>" + BackupSuffix + " back to <path>.", Idempotent: false, PlanExact: true, Rollback: "write the file again",
				Params: []provider.ParamSpec{pathParam}},
			{Name: "ssh.run_command", Title: "Run allowlisted command", Support: provider.SupportedWithLimits, BaseRisk: "high",
				Description: "Runs one command that the connection's allowed_commands lists exactly, then an optional allowlisted check command whose exit status decides verification.",
				Idempotent:  false, PlanExact: false, Rollback: "none in general: commands are arbitrary to AETHERION",
				Params:      []provider.ParamSpec{{Name: "command", Type: "string", Required: true}, {Name: "verify_command", Type: "string", Description: "Allowlisted command that exits 0 when the change took effect"}},
				Limitations: []string{"the plan cannot predict what a command does", "without verify_command the outcome is inconclusive"}},
		},
		Limitations: []string{
			"Linux only; discovery reads /proc, /sys, /etc/os-release and df.",
			"Host keys must be pinned; keyboard-interactive and password authentication are not supported.",
			"Packages and systemd units are not yet discovered.",
		},
		CatalogIDs: []string{"CAP-INF-001", "CAP-INT-011"},
	}
}

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := parseConfig(m)
	return err
}

type session struct {
	cfg config
	cl  *xssh.Client
}

func dial(ctx context.Context, conn provider.Connection) (*session, error) {
	cfg, err := parseConfig(conn.Config)
	if err != nil {
		return nil, provider.Permanent("invalid connection configuration", err)
	}
	signer, err := xssh.ParsePrivateKey([]byte(conn.Secret))
	if err != nil {
		return nil, provider.WithCode(provider.Permanent("the connection secret must be an unencrypted OpenSSH private key", nil), provider.CodeAuth)
	}
	cc := &xssh.ClientConfig{User: cfg.user, Auth: []xssh.AuthMethod{xssh.PublicKeys(signer)}, HostKeyCallback: xssh.FixedHostKey(cfg.hostKey),
		Timeout: 15 * time.Second, HostKeyAlgorithms: []string{cfg.hostKey.Type()}}
	d := net.Dialer{Timeout: 15 * time.Second, Control: netguard.Control}
	nc, err := d.DialContext(ctx, "tcp", cfg.addr)
	if err != nil {
		return nil, provider.WithCode(provider.Transient("host unreachable", err), provider.CodeUnavailable)
	}
	c, chans, reqs, err := xssh.NewClientConn(nc, cfg.addr, cc)
	if err != nil {
		nc.Close()
		if strings.Contains(err.Error(), "host key mismatch") {
			return nil, provider.Permanent("the host presented a different host key than the pinned one: refusing to connect", err)
		}
		if strings.Contains(err.Error(), "unable to authenticate") {
			return nil, provider.WithCode(provider.Permanent("the key was not accepted", err), provider.CodeAuth)
		}
		return nil, provider.Transient("ssh handshake failed", err)
	}
	return &session{cfg: cfg, cl: xssh.NewClient(c, chans, reqs)}, nil
}

func (s *session) Close() { s.cl.Close() }

// run executes one command with optional stdin and returns stdout, stderr and the exit code.
func (s *session) run(ctx context.Context, cmd string, stdin []byte) (string, string, int, error) {
	sess, err := s.cl.NewSession()
	if err != nil {
		return "", "", -1, provider.Transient("ssh session failed", err)
	}
	defer sess.Close()
	var out, errb bytes.Buffer
	sess.Stdout, sess.Stderr = &out, &errb
	if stdin != nil {
		sess.Stdin = bytes.NewReader(stdin)
	}
	done := make(chan error, 1)
	go func() { done <- sess.Run(cmd) }()
	select {
	case <-ctx.Done():
		_ = sess.Signal(xssh.SIGKILL)
		return "", "", -1, provider.WithCode(provider.Transient("command timed out", ctx.Err()), provider.CodeTimeout)
	case err = <-done:
	}
	code := 0
	if err != nil {
		var ee *xssh.ExitError
		if !errors.As(err, &ee) {
			return out.String(), errb.String(), -1, provider.Transient("command failed to run", err)
		}
		code = ee.ExitStatus()
	}
	return out.String(), errb.String(), code, nil
}

// quote makes a single-quoted shell word.
func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// Health connects and runs a trivial command.
func (p *Provider) Health(ctx context.Context, conn provider.Connection) error {
	s, err := dial(ctx, conn)
	if err != nil {
		return err
	}
	defer s.Close()
	if _, _, code, err := s.run(ctx, "true", nil); err != nil || code != 0 {
		return provider.Transient("the host did not run a command", err)
	}
	return nil
}

// fileState is what the host says about a path.
type fileState struct {
	exists bool
	sha    string
	mode   string
	size   int64
}

func (s *session) stat(ctx context.Context, path string) (fileState, error) {
	// stat -c works with GNU coreutils and BusyBox.
	out, _, code, err := s.run(ctx, "if [ -f "+quote(path)+" ]; then stat -c '%a %s' "+quote(path)+" && sha256sum "+quote(path)+"; else echo absent; fi", nil)
	if err != nil {
		return fileState{}, err
	}
	if code != 0 {
		return fileState{}, provider.Business("could not read %s on the host", path)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) == 1 && lines[0] == "absent" {
		return fileState{}, nil
	}
	if len(lines) < 2 {
		return fileState{}, provider.Business("unexpected stat output for %s", path)
	}
	f := strings.Fields(lines[0])
	h := strings.Fields(lines[1])
	if len(f) < 2 || len(h) < 1 {
		return fileState{}, provider.Business("unexpected stat output for %s", path)
	}
	size, _ := strconv.ParseInt(f[1], 10, 64)
	return fileState{exists: true, mode: fmt.Sprintf("%04s", f[0]), size: size, sha: h[0]}, nil
}

type writeParams struct {
	path, content, mode, sha string
}

func (s *session) writeParams(r provider.ChangeRequest) (writeParams, error) {
	w := writeParams{path: provider.StringParam(r.Params, "path"), content: provider.StringParam(r.Params, "content"), mode: provider.StringParam(r.Params, "mode")}
	if !s.cfg.pathAllowed(w.path) {
		return w, provider.Business("path %q is not under the connection's allowed_paths", w.path)
	}
	if len(w.content) > MaxFileBytes {
		return w, provider.Business("content is larger than 256 KiB")
	}
	if w.mode == "" {
		w.mode = "0644"
	}
	if m, err := strconv.ParseUint(w.mode, 8, 32); err != nil || m > 0o777 {
		return w, provider.Business("mode must be an octal permission such as 0644")
	}
	if len(w.mode) == 3 {
		w.mode = "0" + w.mode
	}
	sum := sha256.Sum256([]byte(w.content))
	w.sha = hex.EncodeToString(sum[:])
	return w, nil
}

func (s *session) commandAllowed(cmd string) bool { return slices.Contains(s.cfg.commands, cmd) }

// Plan describes the change exactly where possible.
func (p *Provider) Plan(ctx context.Context, conn provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	s, err := dial(ctx, conn)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	ref := func(path string) string { return "ssh://" + s.cfg.addr + path }
	switch r.Operation {
	case "ssh.write_file":
		w, err := s.writeParams(r)
		if err != nil {
			return nil, err
		}
		cur, err := s.stat(ctx, w.path)
		if err != nil {
			return nil, err
		}
		pl := &provider.Plan{Exact: true, TargetRef: ref(w.path), Facts: map[string]any{"sha256": w.sha, "mode": w.mode, "previous_sha256": cur.sha, "previous_mode": cur.mode}}
		switch {
		case cur.exists && cur.sha == w.sha && cur.mode == w.mode:
			pl.Noop = true
			pl.Changes = []provider.PlannedChange{{Action: "noop", Type: "host.file", ProviderRef: ref(w.path)}}
		case cur.exists:
			detail := []string{}
			if cur.sha != w.sha {
				detail = append(detail, fmt.Sprintf("content %d -> %d bytes", cur.size, len(w.content)))
			}
			if cur.mode != w.mode {
				detail = append(detail, "mode "+cur.mode+" -> "+w.mode)
			}
			pl.Changes = []provider.PlannedChange{{Action: "update", Type: "host.file", ProviderRef: ref(w.path), Detail: strings.Join(detail, ", ")}}
			pl.Statements = []string{"cp -p " + w.path + " " + w.path + BackupSuffix, "write " + w.path + " (atomic rename), chmod " + w.mode}
		default:
			pl.Changes = []provider.PlannedChange{{Action: "create", Type: "host.file", ProviderRef: ref(w.path), Detail: fmt.Sprintf("%d bytes", len(w.content))}}
			pl.Statements = []string{"write " + w.path + " (atomic rename), chmod " + w.mode}
		}
		return pl, nil
	case "ssh.restore_backup":
		path := provider.StringParam(r.Params, "path")
		if !s.cfg.pathAllowed(path) {
			return nil, provider.Business("path %q is not under the connection's allowed_paths", path)
		}
		bak, err := s.stat(ctx, path+BackupSuffix)
		if err != nil {
			return nil, err
		}
		if !bak.exists {
			return nil, provider.WithCode(provider.Business("there is no backup of %s", path), provider.CodeNotFound)
		}
		return &provider.Plan{Exact: true, TargetRef: ref(path), Statements: []string{"mv " + path + BackupSuffix + " " + path},
			Changes: []provider.PlannedChange{{Action: "update", Type: "host.file", ProviderRef: ref(path), Detail: "restore backup " + bak.sha[:12]}},
			Facts:   map[string]any{"sha256": bak.sha, "mode": bak.mode}}, nil
	case "ssh.run_command":
		cmd := provider.StringParam(r.Params, "command")
		if !s.commandAllowed(cmd) {
			return nil, provider.Business("command is not in the connection's allowed_commands")
		}
		pl := &provider.Plan{Exact: false, TargetRef: "ssh://" + s.cfg.addr, Statements: []string{cmd},
			Changes:  []provider.PlannedChange{{Action: "update", Type: "host", ProviderRef: "ssh://" + s.cfg.addr, Detail: "runs an allowlisted command"}},
			Warnings: []string{"the effect of a command cannot be planned; review it"}}
		if v := provider.StringParam(r.Params, "verify_command"); v != "" {
			if !s.commandAllowed(v) {
				return nil, provider.Business("verify_command is not in the connection's allowed_commands")
			}
			pl.Statements = append(pl.Statements, "verify: "+v)
		} else {
			pl.Warnings = append(pl.Warnings, "no verify_command: the outcome will be inconclusive")
		}
		return pl, nil
	}
	return nil, provider.Business("unknown operation %q", r.Operation)
}

// Apply performs the change.
func (p *Provider) Apply(ctx context.Context, conn provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	s, err := dial(ctx, conn)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	switch r.Operation {
	case "ssh.write_file":
		w, err := s.writeParams(r)
		if err != nil {
			return nil, err
		}
		q, tmp := quote(w.path), quote(w.path+".aetherion.tmp")
		script := "set -e; umask 077; if [ -f " + q + " ]; then cp -p " + q + " " + quote(w.path+BackupSuffix) + "; fi; cat > " + tmp + "; chmod " + w.mode + " " + tmp + "; mv -f " + tmp + " " + q
		_, stderr, code, err := s.run(ctx, "sh -c "+quote(script), []byte(w.content))
		if err != nil {
			return nil, err
		}
		if code != 0 {
			return nil, provider.Business("writing %s failed (exit %d): %s", w.path, code, strings.TrimSpace(stderr))
		}
		return &provider.ApplyResult{Applied: true, Output: []string{fmt.Sprintf("wrote %s (%d bytes, mode %s)", w.path, len(w.content), w.mode)}}, nil
	case "ssh.restore_backup":
		path := provider.StringParam(r.Params, "path")
		if !s.cfg.pathAllowed(path) {
			return nil, provider.Business("path %q is not under the connection's allowed_paths", path)
		}
		_, stderr, code, err := s.run(ctx, "mv -f "+quote(path+BackupSuffix)+" "+quote(path), nil)
		if err != nil {
			return nil, err
		}
		if code != 0 {
			return nil, provider.Business("restore failed (exit %d): %s", code, strings.TrimSpace(stderr))
		}
		return &provider.ApplyResult{Applied: true, Output: []string{"restored " + path + " from its backup"}}, nil
	case "ssh.run_command":
		cmd := provider.StringParam(r.Params, "command")
		if !s.commandAllowed(cmd) {
			return nil, provider.Business("command is not in the connection's allowed_commands")
		}
		cctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		defer cancel()
		out, stderr, code, err := s.run(cctx, cmd, nil)
		if err != nil {
			return nil, err
		}
		res := &provider.ApplyResult{Applied: true, Output: []string{fmt.Sprintf("exit %d", code)}}
		if t := tail(out); t != "" {
			res.Output = append(res.Output, "stdout: "+t)
		}
		if t := tail(stderr); t != "" {
			res.Output = append(res.Output, "stderr: "+t)
		}
		if code != 0 {
			return nil, provider.Business("command exited %d: %s", code, tail(stderr))
		}
		return res, nil
	}
	return nil, provider.Business("unknown operation %q", r.Operation)
}

func tail(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 2000 {
		s = "…" + s[len(s)-2000:]
	}
	return s
}

// Verify re-reads the host.
func (p *Provider) Verify(ctx context.Context, conn provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	s, err := dial(ctx, conn)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	check := func(ok bool, name, detail string) *provider.VerifyResult {
		out := provider.Verified
		if !ok {
			out = provider.VerifyFailed
		}
		return &provider.VerifyResult{Outcome: out, Checks: []provider.Check{{Name: name, Passed: ok, Detail: detail}}}
	}
	switch r.Operation {
	case "ssh.write_file":
		w, err := s.writeParams(r)
		if err != nil {
			return nil, err
		}
		cur, err := s.stat(ctx, w.path)
		if err != nil {
			return nil, err
		}
		res := check(cur.exists && cur.sha == w.sha, "content checksum", fmt.Sprintf("host sha256 %s, wanted %s", short(cur.sha), short(w.sha)))
		modeOK := cur.mode == w.mode
		res.Checks = append(res.Checks, provider.Check{Name: "file mode", Passed: modeOK, Detail: "host " + cur.mode + ", wanted " + w.mode})
		if !modeOK {
			res.Outcome = provider.VerifyFailed
		}
		return res, nil
	case "ssh.restore_backup":
		path := provider.StringParam(r.Params, "path")
		cur, err := s.stat(ctx, path)
		if err != nil {
			return nil, err
		}
		bak, err := s.stat(ctx, path+BackupSuffix)
		if err != nil {
			return nil, err
		}
		return check(cur.exists && !bak.exists, "backup restored", fmt.Sprintf("file present=%v (sha256 %s), backup present=%v", cur.exists, short(cur.sha), bak.exists)), nil
	case "ssh.run_command":
		v := provider.StringParam(r.Params, "verify_command")
		if v == "" {
			return &provider.VerifyResult{Outcome: provider.Inconclusive, Checks: []provider.Check{{Name: "verify command", Passed: false, Detail: "no verify_command was given; the effect is not known"}}}, nil
		}
		if !s.commandAllowed(v) {
			return nil, provider.Business("verify_command is not in the connection's allowed_commands")
		}
		_, _, code, err := s.run(ctx, v, nil)
		if err != nil {
			return nil, err
		}
		return check(code == 0, "verify command", fmt.Sprintf("%q exited %d", v, code)), nil
	}
	return nil, provider.Business("unknown operation %q", r.Operation)
}

func short(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	if s == "" {
		return "(absent)"
	}
	return s
}
