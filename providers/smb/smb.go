// Package smb is the first-party SMB2/3 file store (Samba, Windows file servers, NAS shares).
// It authenticates with NTLM, confines paths to one share (and optional base directory),
// discovers the base directory, and serves resumable reads and writes for transfers.
package smb

import (
	"context"
	"errors"
	"github.com/aetherion/aetherion/pkg/provider/netguard"
	"io"
	"net"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	smb2 "github.com/cloudsoda/go-smb2"

	"github.com/aetherion/aetherion/pkg/provider"
	"github.com/aetherion/aetherion/pkg/provider/filebackup"
)

// Name is the provider identifier.
const Name = "smb"

// Provider implements provider.Provider and provider.FileStore for SMB shares.
type Provider struct{}

// New returns a provider.
func New() *Provider { return &Provider{} }

type config struct {
	addr, host, share, user, domain, base string
}

func parseConfig(m map[string]any) (config, error) {
	c := config{host: provider.StringParam(m, "host"), share: provider.StringParam(m, "share"), user: provider.StringParam(m, "user"),
		domain: provider.StringParam(m, "domain"), base: strings.Trim(provider.StringParam(m, "base"), "/")}
	port := provider.IntParam(m, "port", 445)
	var errs []error
	if c.host == "" || strings.ContainsAny(c.host, "/\\@ ") {
		errs = append(errs, errors.New("host is required"))
	}
	if port < 1 || port > 65535 {
		errs = append(errs, errors.New("port must be 1-65535"))
	}
	if c.share == "" || strings.ContainsAny(c.share, "/\\$") {
		errs = append(errs, errors.New("share is required (administrative $ shares are refused)"))
	}
	if c.user == "" {
		errs = append(errs, errors.New("user is required"))
	}
	if c.base != "" {
		if _, err := provider.CleanFilePath(c.base); err != nil {
			errs = append(errs, errors.New("base must be a relative directory inside the share"))
		}
	}
	c.addr = net.JoinHostPort(c.host, strconv.Itoa(port))
	return c, errors.Join(errs...)
}

// Describe declares capabilities honestly.
func (p *Provider) Describe() provider.Capabilities {
	return provider.Capabilities{
		Name: Name, DisplayName: "SMB share", Category: "storage", Version: "0.1.0",
		ContractVersion: provider.ContractVersion, Publisher: "AETHERION", License: "Apache-2.0",
		TestedVersions: []string{"Samba 4"}, Discover: provider.SupportedWithLimits,
		Config: []provider.ParamSpec{{Name: "host", Type: "string", Required: true}, {Name: "port", Type: "int", Default: 445},
			{Name: "share", Type: "string", Required: true}, {Name: "base", Type: "string", Description: "Directory inside the share that all paths are confined to"},
			{Name: "user", Type: "string", Required: true}, {Name: "domain", Type: "string"}},
		SecretHint: "The user's password, stored as a secret reference (NTLM authentication).",
		Limitations: []string{"Read-only as a provider; files are written only by transfers.", "Kerberos authentication is not supported; NTLM only.",
			"Whether the server encrypts the session is not verified, so transfers treat SMB as unencrypted unless allow_unencrypted is set.",
			"Discovery lists the base directory's top-level entries (at most 1000). Tested against Samba 4; Windows Server is untested."},
		Backup:     filebackup.Support("in transit only when the share enforces SMB3 encryption", "Files are read through the share; open files locked by Windows are skipped with an error."),
		CatalogIDs: []string{"CAP-INT-062", "CAP-BDR-007"},
	}
}

// ValidateConfig checks non-secret configuration.
func (p *Provider) ValidateConfig(m map[string]any) error {
	_, err := parseConfig(m)
	return err
}

type session struct {
	s     *smb2.Session
	share *smb2.Share
	base  string
}

func dial(ctx context.Context, conn provider.Connection) (*session, config, error) {
	c, err := parseConfig(conn.Config)
	if err != nil {
		return nil, c, provider.Permanent("invalid connection configuration", err)
	}
	d := &smb2.Dialer{Initiator: &smb2.NTLMInitiator{User: c.user, Password: conn.Secret, Domain: c.domain}}
	dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	s, err := func() (*smb2.Session, error) {
		nc, err := netguard.Dialer(15*time.Second).DialContext(dctx, "tcp", c.addr)
		if err != nil {
			return nil, err
		}
		s, err := d.DialConn(dctx, nc, c.addr)
		if err != nil {
			nc.Close()
		}
		return s, err
	}()
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "logon") || strings.Contains(strings.ToLower(err.Error()), "access denied") {
			return nil, c, provider.WithCode(provider.Permanent("authentication failed", err), provider.CodeAuth)
		}
		return nil, c, provider.WithCode(provider.Transient("smb server unreachable", err), provider.CodeUnavailable)
	}
	sh, err := s.Mount(`\\` + c.host + `\` + c.share)
	if err != nil {
		s.Logoff()
		if strings.Contains(strings.ToLower(err.Error()), "access") {
			return nil, c, provider.WithCode(provider.Permanent("access to the share denied", err), provider.CodeAuth)
		}
		return nil, c, provider.WithCode(provider.Business("share %s not available: %v", c.share, err), provider.CodeNotFound)
	}
	sh = sh.WithContext(ctx)
	if c.base != "" {
		if fi, err := sh.Stat(winPath(c.base)); err != nil || !fi.IsDir() {
			sh.Umount()
			s.Logoff()
			return nil, c, provider.WithCode(provider.Business("base %s is not a directory in the share", c.base), provider.CodeNotFound)
		}
	}
	return &session{s: s, share: sh, base: c.base}, c, nil
}

func winPath(p string) string { return strings.ReplaceAll(p, "/", `\`) }

func (s *session) abs(p string) (string, error) {
	clean, err := provider.CleanFilePath(p)
	if err != nil {
		return "", err
	}
	if s.base != "" {
		clean = s.base + "/" + clean
	}
	return winPath(clean), nil
}

func classify(err error) error {
	switch {
	case errors.Is(err, os.ErrNotExist):
		return provider.WithCode(provider.Business("no such file"), provider.CodeNotFound)
	case errors.Is(err, os.ErrPermission):
		return provider.WithCode(provider.Permanent("permission denied", err), provider.CodeAuth)
	}
	return provider.Transient("smb error", err)
}

// Health connects and mounts the share.
func (p *Provider) Health(ctx context.Context, conn provider.Connection) error {
	s, _, err := dial(ctx, conn)
	if err != nil {
		return err
	}
	return s.Close()
}

// Discover lists the base directory.
func (p *Provider) Discover(ctx context.Context, conn provider.Connection) (*provider.Observation, error) {
	s, c, err := dial(ctx, conn)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	root := "smb://" + c.addr + "/" + c.share
	if c.base != "" {
		root += "/" + c.base
	}
	dir := "."
	if c.base != "" {
		dir = winPath(c.base)
	}
	entries, err := s.share.ReadDir(dir)
	if err != nil {
		return nil, classify(err)
	}
	o := &provider.Observation{ObservedAt: time.Now().UTC(), Coverage: map[string]any{"depth": 1}}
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
	o.Entities = append([]provider.EntityObservation{{Type: "file.store", Name: c.host + "/" + c.share, ProviderRef: root,
		Attrs: map[string]any{"protocol": "smb", "share": c.share}, ObservedState: map[string]any{"top_level_files": files, "top_level_bytes": bytes}}}, o.Entities...)
	return o, nil
}

func readOnly() error {
	return provider.WithCode(provider.Business("the SMB provider has no change operations; use a transfer"), provider.CodeInvalid)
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

// OpenFiles opens a session on the share.
func (p *Provider) OpenFiles(ctx context.Context, conn provider.Connection) (provider.FileSession, error) {
	s, _, err := dial(ctx, conn)
	return s, err
}

func (s *session) Stat(_ context.Context, p string) (provider.FileInfo, error) {
	a, err := s.abs(p)
	if err != nil {
		return provider.FileInfo{}, err
	}
	fi, err := s.share.Stat(a)
	if errors.Is(err, os.ErrNotExist) {
		return provider.FileInfo{}, nil
	}
	if err != nil {
		return provider.FileInfo{}, classify(err)
	}
	if fi.IsDir() {
		return provider.FileInfo{}, provider.Business("%s is a directory", p)
	}
	return provider.FileInfo{Exists: true, Size: fi.Size(), ModTime: fi.ModTime()}, nil
}

func (s *session) Open(_ context.Context, p string, offset int64) (io.ReadCloser, error) {
	a, err := s.abs(p)
	if err != nil {
		return nil, err
	}
	f, err := s.share.Open(a)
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
	if dir := path.Dir(strings.ReplaceAll(a, `\`, "/")); dir != "." {
		if err := s.share.MkdirAll(winPath(dir), 0o755); err != nil {
			return nil, classify(err)
		}
	}
	flags := os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	if offset > 0 {
		flags = os.O_WRONLY
	}
	f, err := s.share.OpenFile(a, flags, 0o644)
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
	_ = s.share.Remove(b)
	if err := s.share.Rename(a, b); err != nil {
		return classify(err)
	}
	return nil
}

func (s *session) Remove(_ context.Context, p string) error {
	a, err := s.abs(p)
	if err != nil {
		return err
	}
	if err := s.share.Remove(a); err != nil && !errors.Is(err, os.ErrNotExist) {
		return classify(err)
	}
	return nil
}

func (s *session) Caps() provider.FileCaps {
	return provider.FileCaps{Append: true, Rename: true, Encrypted: false}
}

func (s *session) Close() error {
	s.share.Umount()
	return s.s.Logoff()
}
