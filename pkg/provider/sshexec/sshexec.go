// Package sshexec runs commands on a host over SSH for providers, with the host key pinned:
// an unknown or changed host key is always refused.
package sshexec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"github.com/aetherion/aetherion/pkg/provider/netguard"
	"net"
	"strconv"
	"strings"
	"time"

	xssh "golang.org/x/crypto/ssh"

	"github.com/aetherion/aetherion/pkg/provider"
)

// Target is where to connect.
type Target struct {
	Addr    string
	User    string
	HostKey xssh.PublicKey
}

// ParseTarget reads host, port, user and host_key from a connection configuration.
func ParseTarget(m map[string]any, defaultPort int) (Target, error) {
	t := Target{User: provider.StringParam(m, "user")}
	h := provider.StringParam(m, "host")
	port := provider.IntParam(m, "port", defaultPort)
	var errs []error
	if h == "" || strings.ContainsAny(h, "/?#@ ") {
		errs = append(errs, errors.New("host is required"))
	}
	if port <= 0 || port > 65535 {
		errs = append(errs, errors.New("port must be 1-65535"))
	}
	t.Addr = net.JoinHostPort(h, strconv.Itoa(port))
	if t.User == "" || strings.ContainsAny(t.User, " /@:") {
		errs = append(errs, errors.New("user is required"))
	}
	hk := strings.TrimSpace(provider.StringParam(m, "host_key"))
	if hk == "" {
		errs = append(errs, errors.New("host_key is required: unknown host keys are never trusted"))
	} else {
		fields := strings.Fields(hk)
		if len(fields) >= 3 && !strings.HasPrefix(fields[0], "ssh-") && !strings.HasPrefix(fields[0], "ecdsa-") {
			hk = strings.Join(fields[1:], " ")
		}
		k, _, _, _, err := xssh.ParseAuthorizedKey([]byte(hk))
		if err != nil {
			errs = append(errs, fmt.Errorf("host_key is not a public key: %v", err))
		}
		t.HostKey = k
	}
	return t, errors.Join(errs...)
}

// Session is one SSH connection.
type Session struct{ cl *xssh.Client }

// Dial connects with the private key in secret.
func Dial(ctx context.Context, t Target, secret string) (*Session, error) {
	signer, err := xssh.ParsePrivateKey([]byte(secret))
	if err != nil {
		return nil, provider.WithCode(provider.Permanent("the connection secret must be an unencrypted OpenSSH private key", nil), provider.CodeAuth)
	}
	cc := &xssh.ClientConfig{User: t.User, Auth: []xssh.AuthMethod{xssh.PublicKeys(signer)}, HostKeyCallback: xssh.FixedHostKey(t.HostKey),
		Timeout: 15 * time.Second, HostKeyAlgorithms: []string{t.HostKey.Type()}}
	d := net.Dialer{Timeout: 15 * time.Second, Control: netguard.Control}
	nc, err := d.DialContext(ctx, "tcp", t.Addr)
	if err != nil {
		return nil, provider.WithCode(provider.Transient("host unreachable", err), provider.CodeUnavailable)
	}
	c, chans, reqs, err := xssh.NewClientConn(nc, t.Addr, cc)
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
	return &Session{cl: xssh.NewClient(c, chans, reqs)}, nil
}

// Close ends the connection.
func (s *Session) Close() { s.cl.Close() }

// Run executes one command and returns stdout, stderr and the exit code.
func (s *Session) Run(ctx context.Context, cmd string) (string, string, int, error) {
	sess, err := s.cl.NewSession()
	if err != nil {
		return "", "", -1, provider.Transient("ssh session failed", err)
	}
	defer sess.Close()
	var out, errb bytes.Buffer
	sess.Stdout, sess.Stderr = &out, &errb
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

// Quote makes a single-quoted shell word.
func Quote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
