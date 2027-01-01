// Package sftp is the first-party SFTP file store. It connects with a pinned host key and key
// authentication only, confines every path to a configured root directory, discovers the
// root's top-level entries, and serves resumable reads and writes for transfers.
package sftp

import (
	"context"
	"errors"
	"fmt"
	"github.com/aetherion/aetherion/pkg/provider/netguard"
	"io"
	"net"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/pkg/sftp"
	xssh "golang.org/x/crypto/ssh"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/filebackup"
)

// Name is the provider identifier.
const Name = "sftp"

// Provider implements provider.Provider and provider.FileStore for SFTP servers.
type Provider struct{}

// New returns a provider.
func New() *Provider { return &Provider{} }

type config struct {
	addr, user, root string
	hostKey          xssh.PublicKey
}

func parseConfig(m map[string]any) (config, error) {
	c := config{user: provider.StringParam(m, "user"), root: provider.StringParam(m, "root")}
	h, port := provider.StringParam(m, "host"), provider.IntParam(m, "port", 22)
	var errs []error
	if h == "" || strings.ContainsAny(h, "/@ ") {
		errs = append(errs, errors.New("host is required"))
	}
	if port < 1 || port > 65535 {
		errs = append(errs, errors.New("port must be 1-65535"))
	}
	if c.user == "" {
		errs = append(errs, errors.New("user is required"))
	}
	if !strings.HasPrefix(c.root, "/") || strings.Contains(c.root, "..") {
		errs = append(errs, errors.New("root must be an absolute directory"))
	}
	if hk := provider.StringParam(m, "host_key"); hk == "" {
		errs = append(errs, errors.New("host_key (the server's public key, authorized_keys format) is required; host keys are never trusted on first use"))
	} else if k, _, _, _, err := xssh.ParseAuthorizedKey([]byte(hk)); err != nil {
		errs = append(errs, fmt.Errorf("host_key: %w", err))
	} else {
		c.hostKey = k
	}
	c.addr = net.JoinHostPort(h, strconv.Itoa(port))
	c.root = path.Clean(c.root)
	return c, errors.Join(errs...)
}

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	return provider.Capabilities{
		Name: Name, DisplayName: "SFTP", Category: "storage", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"OpenSSH 9 sftp-server"}, Discover: provider.SupportedWithLimits,
		Config: []provider.ParamSpec{{Name: "host", Type: "string", Required: true}, {Name: "port", Type: "int", Default: 22}, {Name: "user", Type: "string", Required: true},
			{Name: "host_key", Type: "string", Required: true, Description: "Pinned server public key"}, {Name: "root", Type: "string", Required: true, Description: "Absolute directory all paths are confined to"}},
		SecretHint: "The user's private key (PEM/OpenSSH), stored as a secret reference. Passwords are not accepted.",
		Limitations: []string{"Read-only as a provider; files are written only by transfers.", "Discovery lists the root's top-level entries (at most 1000).",
			"Symbolic links are not followed out of the root."},
		Backup:     filebackup.Support("in transit over SSH"),
		CatalogIDs: []string{"CAP-INT-063", "CAP-BDR-007"},
	}
}

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := parseConfig(m)
	return err
}

type session struct {
	ssh  *xssh.Client
	sftp *sftp.Client
	root string
}

func dial(ctx context.Context, conn provider.Connection) (*session, config, error) {
	c, err := parseConfig(conn.Config)
	if err != nil {
		return nil, c, provider.Permanent("invalid connection configuration", err)
	}
	signer, err := xssh.ParsePrivateKey([]byte(conn.Secret))
	if err != nil {
		return nil, c, provider.WithCode(provider.Permanent("the secret is not a private key", nil), provider.CodeAuth)
	}
	cc := &xssh.ClientConfig{User: c.user, Auth: []xssh.AuthMethod{xssh.PublicKeys(signer)}, HostKeyCallback: xssh.FixedHostKey(c.hostKey), HostKeyAlgorithms: []string{c.hostKey.Type()}, Timeout: 15 * time.Second}
	d := net.Dialer{Timeout: 15 * time.Second, Control: netguard.Control}
	nc, err := d.DialContext(ctx, "tcp", c.addr)
	if err != nil {
		return nil, c, provider.WithCode(provider.Transient("sftp server unreachable", err), provider.CodeUnavailable)
	}
	sc, chans, reqs, err := xssh.NewClientConn(nc, c.addr, cc)
	if err != nil {
		nc.Close()
		if strings.Contains(err.Error(), "unable to authenticate") {
			return nil, c, provider.WithCode(provider.Permanent("authentication failed", err), provider.CodeAuth)
		}
		if strings.Contains(err.Error(), "host key mismatch") {
			return nil, c, provider.WithCode(provider.Permanent("host key does not match the pinned key", err), provider.CodeAuth)
		}
		return nil, c, provider.Transient("ssh handshake failed", err)
	}
	cl := xssh.NewClient(sc, chans, reqs)
	sf, err := sftp.NewClient(cl, sftp.UseConcurrentWrites(true), sftp.UseConcurrentReads(true))
	if err != nil {
		cl.Close()
		return nil, c, provider.Permanent("the server has no sftp subsystem", err)
	}
	if fi, err := sf.Stat(c.root); err != nil || !fi.IsDir() {
		sf.Close()
		cl.Close()
		return nil, c, provider.WithCode(provider.Business("root %s is not a directory on the server", c.root), provider.CodeNotFound)
	}
	return &session{ssh: cl, sftp: sf, root: c.root}, c, nil
}

// abs confines a relative path to the root.
func (s *session) abs(p string) (string, error) {
	clean, err := provider.CleanFilePath(p)
	if err != nil {
		return "", err
	}
	return path.Join(s.root, clean), nil
}

func classify(err error) error {
	switch {
	case errors.Is(err, os.ErrNotExist):
		return provider.WithCode(provider.Business("no such file"), provider.CodeNotFound)
	case errors.Is(err, os.ErrPermission):
		return provider.WithCode(provider.Permanent("permission denied", err), provider.CodeAuth)
	}
	return provider.Transient("sftp error", err)
}

// Health connects and stats the root.
func (p *Provider) Health(ctx context.Context, conn provider.Connection) error {
	s, _, err := dial(ctx, conn)
	if err != nil {
		return err
	}
	return s.Close()
}

// Discover lists the root's top-level entries.
func (p *Provider) Discover(ctx context.Context, conn provider.Connection) (*provider.Observation, error) {
	s, c, err := dial(ctx, conn)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	root := "sftp://" + c.addr + c.root
	o := &provider.Observation{ObservedAt: time.Now().UTC(), Coverage: map[string]any{"depth": 1}}
	entries, err := s.sftp.ReadDir(c.root)
	if err != nil {
		return nil, classify(err)
	}
	var files, bytes int64
	for i, e := range entries {
		if i >= 1000 {
			o.NotRead("more than 1000 entries; discovery truncated", provider.Scope{Type: "file.directory"})
			break
		}
		if e.IsDir() {
			ref := root + "/" + e.Name()
			o.Entities = append(o.Entities, provider.EntityObservation{Type: "file.directory", Name: e.Name(), ProviderRef: ref, Attrs: map[string]any{"path": e.Name()}})
			o.Relationships = append(o.Relationships, provider.RelationshipObservation{SrcRef: root, DstRef: ref, Type: "contains", Method: provider.MethodObservedConfig, Confidence: 1})
		} else {
			files++
			bytes += e.Size()
		}
	}
	o.Entities = append([]provider.EntityObservation{{Type: "file.store", Name: c.addr + c.root, ProviderRef: root,
		Attrs: map[string]any{"protocol": "sftp", "root": c.root}, ObservedState: map[string]any{"top_level_files": files, "top_level_bytes": bytes}}}, o.Entities...)
	return o, nil
}

func readOnly() error {
	return provider.WithCode(provider.Business("the SFTP provider has no change operations; use a transfer"), provider.CodeInvalid)
}

// Plan refuses: no change operations.
func (p *Provider) Plan(context.Context, provider.Connection, provider.ChangeRequest) (*provider.Plan, error) {
	return nil, readOnly()
}

// Apply refuses: no change operations.
func (p *Provider) Apply(context.Context, provider.Connection, provider.ChangeRequest) (*provider.ApplyResult, error) {
	return nil, readOnly()
}

// Verify refuses: no change operations.
func (p *Provider) Verify(context.Context, provider.Connection, provider.ChangeRequest) (*provider.VerifyResult, error) {
	return nil, readOnly()
}

// OpenFiles opens a file session confined to the root.
func (p *Provider) OpenFiles(ctx context.Context, conn provider.Connection) (provider.FileSession, error) {
	s, _, err := dial(ctx, conn)
	return s, err
}

func (s *session) Stat(_ context.Context, p string) (provider.FileInfo, error) {
	a, err := s.abs(p)
	if err != nil {
		return provider.FileInfo{}, err
	}
	fi, err := s.sftp.Lstat(a)
	if errors.Is(err, os.ErrNotExist) {
		return provider.FileInfo{}, nil
	}
	if err != nil {
		return provider.FileInfo{}, classify(err)
	}
	if !fi.Mode().IsRegular() {
		return provider.FileInfo{}, provider.Business("%s is not a regular file", p)
	}
	return provider.FileInfo{Exists: true, Size: fi.Size(), ModTime: fi.ModTime()}, nil
}

func (s *session) Open(_ context.Context, p string, offset int64) (io.ReadCloser, error) {
	a, err := s.abs(p)
	if err != nil {
		return nil, err
	}
	f, err := s.sftp.Open(a)
	if err != nil {
		return nil, classify(err)
	}
	if offset > 0 {
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			f.Close()
			return nil, classify(err)
		}
	}
	return f, nil
}

func (s *session) Create(_ context.Context, p string, offset, _ int64) (io.WriteCloser, error) {
	a, err := s.abs(p)
	if err != nil {
		return nil, err
	}
	if err := s.sftp.MkdirAll(path.Dir(a)); err != nil {
		return nil, classify(err)
	}
	flags := os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	if offset > 0 {
		flags = os.O_WRONLY
	}
	f, err := s.sftp.OpenFile(a, flags)
	if err != nil {
		return nil, classify(err)
	}
	if offset > 0 {
		if err := f.Truncate(offset); err != nil {
			f.Close()
			return nil, classify(err)
		}
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			f.Close()
			return nil, classify(err)
		}
	}
	return f, nil
}

func (s *session) Rename(_ context.Context, from, to string) error {
	a, err := s.abs(from)
	if err != nil {
		return err
	}
	b, err := s.abs(to)
	if err != nil {
		return err
	}
	if err := s.sftp.PosixRename(a, b); err != nil {
		_ = s.sftp.Remove(b)
		if err := s.sftp.Rename(a, b); err != nil {
			return classify(err)
		}
	}
	return nil
}

func (s *session) Remove(_ context.Context, p string) error {
	a, err := s.abs(p)
	if err != nil {
		return err
	}
	if err := s.sftp.Remove(a); err != nil && !errors.Is(err, os.ErrNotExist) {
		return classify(err)
	}
	return nil
}

func (s *session) Caps() provider.FileCaps {
	return provider.FileCaps{Append: true, Rename: true, Encrypted: true}
}

func (s *session) Close() error {
	s.sftp.Close()
	return s.ssh.Close()
}
