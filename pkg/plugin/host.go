package plugin

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	"github.com/aetherion/aetherion/pkg/provider"
)

// Host starts a plugin executable on demand and keeps one process running.
type Host struct {
	Path string
	Args []string // set by the operator, never by tenants
	// StartTimeout bounds the wait for the handshake line (default 10 s).
	StartTimeout time.Duration
	// CallTimeout bounds one call (default 10 minutes).
	CallTimeout time.Duration

	mu       sync.Mutex
	cmd      *exec.Cmd
	stdin    io.WriteCloser
	conn     *grpc.ClientConn
	dir      string
	services []string
	exited   chan struct{}
	starts   int
}

// Starts reports how many times the process was started (restarts after a crash count).
func (h *Host) Starts() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.starts
}

// Pid returns the running process id, or 0.
func (h *Host) Pid() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.cmd == nil || h.cmd.Process == nil {
		return 0
	}
	return h.cmd.Process.Pid
}

func (h *Host) alive() bool {
	if h.conn == nil {
		return false
	}
	select {
	case <-h.exited:
		return false
	default:
		return true
	}
}

// client returns a connection to a running plugin, starting it if needed.
func (h *Host) client(ctx context.Context) (*grpc.ClientConn, []string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.alive() {
		return h.conn, h.services, nil
	}
	h.stopLocked()
	dir, err := os.MkdirTemp("", "aeth-plugin-")
	if err != nil {
		return nil, nil, err
	}
	cmd := exec.Command(h.Path, h.Args...)
	// A clean environment: the plugin inherits none of the host's variables (and so none of its
	// credentials); it gets only what it needs to find its socket directory.
	cmd.Env = []string{EnvMagic + "=" + MagicValue, EnvDir + "=" + dir, "PATH=/usr/local/bin:/usr/bin:/bin", "HOME=" + dir, "TMPDIR=" + dir}
	cmd.Dir = dir
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		os.RemoveAll(dir)
		return nil, nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		os.RemoveAll(dir)
		return nil, nil, err
	}
	if err := cmd.Start(); err != nil {
		os.RemoveAll(dir)
		return nil, nil, provider.Permanent("start plugin "+h.Path, err)
	}
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	lines := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(stdout)
		if sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
		_, _ = io.Copy(io.Discard, stdout)
	}()
	timeout := h.StartTimeout
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	fail := func(err error) (*grpc.ClientConn, []string, error) {
		_ = stdin.Close()
		_ = cmd.Process.Kill()
		<-exited
		os.RemoveAll(dir)
		return nil, nil, err
	}
	var line string
	select {
	case l, ok := <-lines:
		if !ok {
			return fail(provider.Permanent("plugin "+h.Path+" exited without a handshake", nil))
		}
		line = l
	case <-time.After(timeout):
		return fail(provider.Permanent("plugin "+h.Path+" sent no handshake within "+timeout.String(), nil))
	case <-ctx.Done():
		return fail(ctx.Err())
	}
	parts := strings.Split(line, "|")
	if len(parts) != 5 || parts[0] != "AETHER_PLUGIN" || parts[2] != "unix" {
		return fail(provider.Permanent(fmt.Sprintf("plugin %s sent an invalid handshake %q", h.Path, line), nil))
	}
	if v, err := strconv.Atoi(parts[1]); err != nil || v != ProtocolVersion {
		return fail(provider.Permanent(fmt.Sprintf("plugin %s speaks protocol %s; this host speaks %d", h.Path, parts[1], ProtocolVersion), nil))
	}
	if !strings.HasPrefix(parts[3], dir+string(os.PathSeparator)) {
		return fail(provider.Permanent("plugin "+h.Path+" announced a socket outside its directory", nil))
	}
	cc, err := grpc.NewClient("unix://"+parts[3], grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.CallContentSubtype("json"), grpc.MaxCallRecvMsgSize(64<<20)))
	if err != nil {
		return fail(err)
	}
	h.cmd, h.stdin, h.conn, h.dir, h.services, h.exited = cmd, stdin, cc, dir, strings.Split(parts[4], ","), exited
	h.starts++
	return cc, h.services, nil
}

func (h *Host) stopLocked() {
	if h.conn != nil {
		_ = h.conn.Close()
	}
	if h.stdin != nil {
		_ = h.stdin.Close()
	}
	if h.cmd != nil && h.exited != nil {
		select {
		case <-h.exited:
		case <-time.After(3 * time.Second):
			_ = h.cmd.Process.Kill()
			<-h.exited
		}
	}
	if h.dir != "" {
		os.RemoveAll(h.dir)
	}
	h.cmd, h.stdin, h.conn, h.dir, h.services, h.exited = nil, nil, nil, "", nil, nil
}

// Close stops the plugin process.
func (h *Host) Close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.stopLocked()
}

// Serves reports whether the plugin serves a service, starting it if needed.
func (h *Host) Serves(ctx context.Context, service string) (bool, error) {
	_, services, err := h.client(ctx)
	if err != nil {
		return false, err
	}
	for _, s := range services {
		if s == service {
			return true, nil
		}
	}
	return false, nil
}

func (h *Host) call(ctx context.Context, service, method string, in, out any) error {
	cc, services, err := h.client(ctx)
	if err != nil {
		return err
	}
	found := false
	for _, s := range services {
		found = found || s == service
	}
	if !found {
		return provider.Permanent(fmt.Sprintf("plugin %s does not serve %s", h.Path, service), nil)
	}
	timeout := h.CallTimeout
	if timeout == 0 {
		timeout = 10 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	err = cc.Invoke(ctx, "/"+service+"/"+method, in, out)
	if status.Code(err) == codes.Unavailable {
		// The process may have died. Wait briefly for it to be reaped so the next call starts a
		// new one. The failed call is not retried: it may have had an effect.
		h.mu.Lock()
		exited := h.exited
		h.mu.Unlock()
		if exited != nil {
			select {
			case <-exited:
			case <-time.After(time.Second):
			}
		}
	}
	return fromStatus(err)
}

// Provider is a provider.Provider backed by a plugin process. Capabilities are read once.
type Provider struct {
	Host *Host
	caps *provider.Capabilities
	mu   sync.Mutex
}

// Load starts the plugin, checks it serves the provider service and reads its capabilities.
func Load(ctx context.Context, path string, args ...string) (*Provider, error) {
	p := &Provider{Host: &Host{Path: path, Args: args}}
	var caps provider.Capabilities
	if err := p.Host.call(ctx, ProviderService, "Describe", &empty{}, &caps); err != nil {
		p.Host.Close()
		return nil, err
	}
	if caps.Name == "" {
		p.Host.Close()
		return nil, provider.Permanent("plugin "+path+" describes a provider without a name", nil)
	}
	p.caps = &caps
	return p, nil
}

// Describe returns the capabilities read at load time.
func (p *Provider) Describe() provider.Capabilities {
	p.mu.Lock()
	defer p.mu.Unlock()
	return *p.caps
}

// ValidateConfig asks the plugin.
func (p *Provider) ValidateConfig(cfg map[string]any) error {
	return p.Host.call(context.Background(), ProviderService, "ValidateConfig", &configMsg{Config: cfg}, &empty{})
}

// Health asks the plugin.
func (p *Provider) Health(ctx context.Context, c provider.Connection) error {
	return p.Host.call(ctx, ProviderService, "Health", &connMsg{Connection: c, Secret: c.Secret}, &empty{})
}

// Discover asks the plugin.
func (p *Provider) Discover(ctx context.Context, c provider.Connection) (*provider.Observation, error) {
	var o provider.Observation
	return &o, p.Host.call(ctx, ProviderService, "Discover", &connMsg{Connection: c, Secret: c.Secret}, &o)
}

// Plan asks the plugin.
func (p *Provider) Plan(ctx context.Context, c provider.Connection, r provider.ChangeRequest) (*provider.Plan, error) {
	var o provider.Plan
	if err := p.Host.call(ctx, ProviderService, "Plan", &changeMsg{Connection: c, Secret: c.Secret, Request: r}, &o); err != nil {
		return nil, err
	}
	return &o, nil
}

// Apply asks the plugin.
func (p *Provider) Apply(ctx context.Context, c provider.Connection, r provider.ChangeRequest) (*provider.ApplyResult, error) {
	var o provider.ApplyResult
	if err := p.Host.call(ctx, ProviderService, "Apply", &changeMsg{Connection: c, Secret: c.Secret, Request: r}, &o); err != nil {
		return nil, err
	}
	return &o, nil
}

// Verify asks the plugin.
func (p *Provider) Verify(ctx context.Context, c provider.Connection, r provider.ChangeRequest) (*provider.VerifyResult, error) {
	var o provider.VerifyResult
	if err := p.Host.call(ctx, ProviderService, "Verify", &changeMsg{Connection: c, Secret: c.Secret, Request: r}, &o); err != nil {
		return nil, err
	}
	return &o, nil
}

// SecretClient resolves secrets through a secret-store plugin.
type SecretClient struct{ Host *Host }

// Resolve asks the plugin for the secret at path.
func (s *SecretClient) Resolve(ctx context.Context, path string) (string, error) {
	var out secretMsg
	if err := s.Host.call(ctx, SecretStoreService, "Resolve", &resolveMsg{Path: path}, &out); err != nil {
		return "", err
	}
	return out.Value, nil
}
